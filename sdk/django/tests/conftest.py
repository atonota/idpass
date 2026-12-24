from secrets import token_urlsafe

import django
from django.conf import settings

from sdk.django.config import idpass_settings


def find_user(issuer, subject):
    from django.contrib.auth import get_user_model

    if (issuer, subject) == ("https://id.example/realms/django", "account-185"):
        return get_user_model().objects.get(username="demo")
    return None


settings.configure(
    SECRET_KEY=token_urlsafe(48),
    ROOT_URLCONF="sdk.django.login",
    ALLOWED_HOSTS=["testserver"],
    LOGIN_REDIRECT_URL="/",
    DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
    INSTALLED_APPS=[
        "django.contrib.auth",
        "django.contrib.contenttypes",
        "django.contrib.sessions",
    ],
    MIDDLEWARE=[
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
    ],
    **idpass_settings(
        issuer="https://id.example/realms/django",
        client_id="django-185",
        client_secret=token_urlsafe(32),
        callback_url="https://testserver/idpass/callback",
        find_user=find_user,
    ),
)
django.setup()
