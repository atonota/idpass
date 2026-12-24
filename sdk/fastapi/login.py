"""FastAPI + Authlib 1.10. Include login_router in an application with
Starlette SessionMiddleware (private random secret, https_only=True,
same_site="lax", max_age=300). Register the exact callback with Keycloak.
Only temporary PKCE data goes in that signed session, never identity or tokens.
"""

from urllib.parse import urlsplit

from authlib.common.errors import AuthlibBaseError
from authlib.integrations.starlette_client import OAuth
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from joserfc.errors import JoseError


def login_router(issuer: str, client_id: str, redirect_uri: str) -> APIRouter:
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
        return JSONResponse(request.state.idpass, headers={"Cache-Control": "no-store"})

    return router
