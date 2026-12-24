"""Include sdk.django.login at the root of the Django URL configuration."""

from time import time

import jwt
import requests
from django.conf import settings
from django.core.exceptions import SuspiciousOperation
from django.http import HttpResponseBadRequest
from django.urls import path, reverse
from django.views.decorators.cache import never_cache
from mozilla_django_oidc.auth import OIDCAuthenticationBackend
from mozilla_django_oidc.views import (
    OIDCAuthenticationCallbackView,
    OIDCAuthenticationRequestView,
)


class IdpassBackend(OIDCAuthenticationBackend):
    def get_token(self, payload):
        # Never forward the client secret or verifier across HTTP redirects.
        response = requests.post(
            self.OIDC_OP_TOKEN_ENDPOINT,
            data=payload,
            timeout=settings.OIDC_TIMEOUT,
            allow_redirects=False,
        )
        if response.status_code != 200:
            raise SuspiciousOperation("Token exchange failed")
        token = response.json()
        if not isinstance(token, dict) or any(
            not isinstance(token.get(k), str) or not token[k] for k in ("id_token", "access_token")
        ):
            raise SuspiciousOperation("Missing token")
        return token

    def get_payload_data(self, token, key):
        # The upstream backend delegates nonce checking to verify_token, but
        # disables audience checks by default. Require the full ID token here.
        claims = jwt.decode(
            token,
            key=key,
            algorithms=["RS256"],
            issuer=settings.IDPASS_ISSUER,
            audience=self.OIDC_RP_CLIENT_ID,
            options={"require": ["iss", "sub", "aud", "exp", "iat", "nonce"]},
        )
        if (
            not claims["sub"]
            or claims["aud"] not in (self.OIDC_RP_CLIENT_ID, [self.OIDC_RP_CLIENT_ID])
            or claims.get("azp", self.OIDC_RP_CLIENT_ID) != self.OIDC_RP_CLIENT_ID
        ):
            raise SuspiciousOperation("Invalid idpass identity")
        return claims

    def get_or_create_user(self, access_token, id_token, payload):
        # Only the host's existing mapping grants access. Never link by email.
        return settings.IDPASS_FIND_USER(payload["iss"], payload["sub"])


def registered_host(request):
    callback = request.build_absolute_uri(reverse("oidc_authentication_callback"))
    return callback == settings.IDPASS_CALLBACK_URL


_start = OIDCAuthenticationRequestView.as_view()


def login(request):
    if not registered_host(request):
        return HttpResponseBadRequest()
    return _start(request)


class Callback(OIDCAuthenticationCallbackView):
    def login_failure(self):
        raise SuspiciousOperation("Invalid idpass response")

    def login_success(self):
        # Django rotates anonymous sessions. Refreshing the same user also
        # needs a new key, even when the upstream view skips auth.login().
        if self.request.user.is_authenticated:
            self.request.session.cycle_key()
        return super().login_success()


_callback = Callback.as_view()


def callback(request):
    query = request.GET
    if (
        not registered_host(request)
        or "error" in query
        or any(len(query.getlist(k)) != 1 or not query[k] for k in ("code", "state"))
        or query.getlist("iss") not in ([], [settings.IDPASS_ISSUER])
    ):
        return HttpResponseBadRequest()
    attempt = request.session.get("oidc_states", {}).get(query["state"])
    if (
        not attempt
        or not attempt.get("code_verifier")
        or not attempt.get("nonce")
        or not 0 <= time() - attempt["added_on"] < 300
    ):
        return HttpResponseBadRequest()
    try:
        return _callback(request)
    except (
        SuspiciousOperation,
        jwt.PyJWTError,
        requests.RequestException,
        KeyError,
        TypeError,
        ValueError,
        AttributeError,
    ):
        return HttpResponseBadRequest()


urlpatterns = [
    path("idpass/login", never_cache(login), name="idpass_login"),
    path("idpass/callback", never_cache(callback), name="oidc_authentication_callback"),
]
