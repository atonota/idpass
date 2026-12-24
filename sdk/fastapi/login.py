"""FastAPI + Authlib 1.10. Include login_router in an application with
Starlette SessionMiddleware (private random secret, https_only=True,
same_site="lax", max_age=300). Register the exact callback with Keycloak.
Only temporary PKCE data goes in that signed session, never identity or tokens.

To recognize the person on later requests, pass ``sessions``: a store shared
by all workers with ``get``, ``set(key, value, timeout)`` and ``delete``.
The browser then keeps only a random ``__Host-idpass`` cookie. Protect pages
with ``Depends(router.identity)`` and end the session with POST /idpass/logout.
"""

import hashlib
import json
import secrets
import time
from urllib.parse import urlsplit

from authlib.common.errors import AuthlibBaseError
from authlib.integrations.starlette_client import OAuth
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from joserfc.errors import JoseError


COOKIE = "__Host-idpass"
SESSION_SECONDS = 3600


def login_router(
    issuer: str, client_id: str, redirect_uri: str, sessions=None
) -> APIRouter:
    """Use server-owned HTTPS configuration for a public Keycloak client."""
    for url in (issuer, redirect_uri):
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.query
            or parsed.fragment
            or parsed.geturl() != url
        ):
            raise ValueError("HTTPS adresi gerekli.")
    if (
        not client_id
        or issuer.endswith("/")
        or urlsplit(redirect_uri).path != "/idpass/callback"
    ):
        raise ValueError("Uygulama ayarları geçersiz.")
    endpoint = issuer + "/protocol/openid-connect"
    client = OAuth().register(
        "idpass",
        client_id=client_id,
        issuer=issuer,
        authorize_url=endpoint + "/auth",
        access_token_url=endpoint + "/token",
        jwks_uri=endpoint + "/certs",
        id_token_signing_alg_values_supported=["RS256"],
        client_kwargs={
            "scope": "openid",
            "code_challenge_method": "S256",
            "token_endpoint_auth_method": "none",
            "timeout": 10,
        },
    )
    router = APIRouter(prefix="/idpass")

    # Workers can share a cache. A different realm or client must never
    # resolve or delete this application's sessions.
    scope = json.dumps([issuer, client_id], separators=(",", ":")).encode()
    prefix = "idpass:" + hashlib.sha256(scope).hexdigest() + ":"

    def session_key(request: Request):
        sid = request.cookies.get(COOKIE)
        return prefix + sid if sessions is not None and sid else None

    def identity(request: Request) -> dict:
        key = session_key(request)
        entry = sessions.get(key) if key else None
        if (
            not isinstance(entry, dict)
            or entry.get("iss") != issuer
            or entry.get("client_id") != client_id
            or not isinstance(entry.get("sub"), str)
            or not entry["sub"].strip()
            or not isinstance(entry.get("exp"), (int, float))
            or not entry["exp"] > time.time()
        ):
            if entry is not None:
                sessions.delete(key)
            raise HTTPException(
                401, "Oturum açın.", headers={"Cache-Control": "no-store"}
            )
        request.state.idpass = {"iss": entry["iss"], "sub": entry["sub"]}
        return request.state.idpass

    async def identity_dependency(request: Request, response: Response) -> dict:
        # Logged-in pages must not be stored by shared caches.
        response.headers["Cache-Control"] = "no-store"
        return identity(request)

    router.identity = identity_dependency

    @router.get("/login")
    async def login(request: Request):
        return await client.authorize_redirect(request, redirect_uri)

    @router.get("/callback")
    async def callback(request: Request):
        query = request.query_params
        if (
            str(request.url.replace(query="")) != redirect_uri
            or any(
                len(query.getlist(k)) != 1 or not query[k] for k in ("state", "code")
            )
            or "error" in query
            or query.getlist("iss") not in ([], [issuer])
        ):
            raise HTTPException(400, "Giriş yanıtı geçersiz.")
        try:
            # Authlib restores and consumes the browser state, verifier and nonce.
            token = await client.authorize_access_token(
                request, claims_options={"iss": {"value": issuer}}, leeway=0
            )
            subject = token["userinfo"]["sub"]
            if (
                not token.get("id_token")
                or not isinstance(subject, str)
                or not subject.strip()
            ):
                raise ValueError
        except (AuthlibBaseError, JoseError, KeyError, ValueError, TypeError):
            raise HTTPException(400, "Giriş doğrulanamadı.") from None
        request.state.idpass = {"iss": issuer, "sub": subject}
        response = JSONResponse(
            request.state.idpass, headers={"Cache-Control": "no-store"}
        )
        if sessions is not None:
            old = session_key(request)
            if old:
                sessions.delete(old)
            sid = secrets.token_urlsafe(32)
            sessions.set(
                prefix + sid,
                {
                    **request.state.idpass,
                    "client_id": client_id,
                    "exp": time.time() + SESSION_SECONDS,
                },
                SESSION_SECONDS,
            )
            response.set_cookie(
                COOKIE,
                sid,
                max_age=SESSION_SECONDS,
                path="/",
                secure=True,
                httponly=True,
                samesite="lax",
            )
        return response

    @router.post("/logout", status_code=204)
    async def logout(request: Request):
        key = session_key(request)
        if key:
            sessions.delete(key)
        response = Response(status_code=204, headers={"Cache-Control": "no-store"})
        response.delete_cookie(
            COOKIE, path="/", secure=True, httponly=True, samesite="lax"
        )
        return response

    return router
