"""IP-P04. Isolated Keycloak and Mailpit trial. No external delivery or production realm.

Requires local Docker, Node, Python 3.14, requests 2.34.2, Authlib 1.10.0
and playwright 1.66.1 with its Chromium or IDPASS_CHROME pointing to a
test browser. Download keycloak-magic-link.jar from sky-cloak/keycloak-magic-link
release v0.3.1, then run python tests/id-p299.py /path/to/keycloak-magic-link.jar.
The jar checksum is checked before the containers start.

The first Mailpit is a private upstream transport fixture. Only the second
represents the end user. A pipe drives the SDK provider and approval in this
test. Neither the production relay nor delivery to an external mailbox is tested.
"""

import hashlib
import json
import os
import re
import secrets
import select
import shutil
import smtplib
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import requests
from authlib.integrations.requests_client import OAuth2Session
from playwright.sync_api import sync_playwright

IMAGE = "quay.io/keycloak/keycloak:26.8.2"
SMTP = "axllent/mailpit@sha256:1c0beb8db617aa61841cfcbb166529a6c246f606059038e3b0bf08d609fbfb3d"
DIGEST = "ade8439e2b67a84c3f483e1c932da43f3250bbae30efe955cf21eaae15ff44e8"
CALLBACK = "https://application.invalid/idpass/callback"
ADDRESS = "trial@example.test"
CLIENT = "idpass-p299"
THEME = Path(__file__).resolve().parents[1] / "theme" / "email"
http = requests.Session()
http.trust_env = False


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.PIPE).strip()


def config():
    return {
        "realm": CLIENT, "enabled": True, "sslRequired": "external",
        "smtpServer": {"host": "post", "port": "1025", "from": "noreply@example.test"},
        "emailTheme": "identity",
        "users": [{"username": "trial", "enabled": True, "email": ADDRESS,
                   "emailVerified": True, "firstName": "Idpass", "lastName": "Trial"}],
        "clients": [{"clientId": CLIENT, "enabled": True, "publicClient": True,
                     "redirectUris": [CALLBACK], "standardFlowEnabled": True,
                     "directAccessGrantsEnabled": False, "consentRequired": True,
                     "attributes": {"pkce.code.challenge.method": "S256"}}],
        "authenticatorConfig": [{"alias": "bound-link", "config": {
            "same-device": "true", "token-lifespan-seconds": "300", "auto-create-user": "false"}}],
        "authenticationFlows": [{"alias": "email-trial", "providerId": "basic-flow",
            "builtIn": False, "topLevel": True, "authenticationExecutions": [{"authenticator": "auth-cookie", "priority": 5, "requirement": "ALTERNATIVE", "authenticatorFlow": False}, {
                "authenticator": "skycloak-magic-link", "authenticatorConfig": "bound-link",
                "priority": 10, "requirement": "ALTERNATIVE", "authenticatorFlow": False}]}],
        "browserFlow": "email-trial",
    }


def wait_for(read):
    for _ in range(480):
        try:
            value = read()
            if value:
                return value
        except (requests.RequestException, ValueError):
            pass
        time.sleep(0.5)
    raise RuntimeError("timeout")


def provision(stack, jar):
    name = "idpass-p299-" + secrets.token_hex(6)
    folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    pinned = folder / "provider.jar"
    pinned.write_bytes(jar.read_bytes())
    if hashlib.sha256(pinned.read_bytes()).hexdigest() != DIGEST:
        raise ValueError("unexpected provider build")
    realm = folder / "data" / "import" / f"{CLIENT}-realm.json"
    realm.parent.mkdir(parents=True)
    realm.write_text(json.dumps(config()))
    docker("network", "create", name)
    stack.callback(docker, "network", "rm", name)

    def container(port, image, *args, alias):
        extra = ["-p", "127.0.0.1::1025"] if alias == "recipient" else []
        cid = docker("create", *extra, "--network", name, "--network-alias", alias, "--log-driver", "none",
                     "-p", f"127.0.0.1::{port}", image, *args)
        stack.callback(docker, "rm", "-f", cid)
        return cid

    def start(cid, port):
        docker("start", cid)
        address = docker("port", cid, str(port))
        if not re.fullmatch(r"127\.0\.0\.1:\d+", address):
            raise ValueError("not a loopback binding")
        return "http://" + address

    mail = start(container(8025, SMTP, alias="post"), 8025)
    recipient = container(8025, SMTP, alias="recipient")
    inbox = start(recipient, 8025)
    smtp = docker("port", recipient, "1025")
    if not re.fullmatch(r"127\.0\.0\.1:\d+", smtp):
        raise ValueError("not a loopback binding")
    kc = container(8080, IMAGE, "start-dev", "--import-realm", alias="auth")
    # Copy public templates and synthetic realm only. No host mount or admin password.
    theme = folder / "identity" / "email"
    shutil.copytree(THEME, theme)
    for kind in ("html", "text"):
        shutil.copyfile(theme / kind / "magiclink-email.ftl", theme / kind / "skycloak-magic-link-email.ftl")
    for path in folder.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    docker("cp", str(pinned), f"{kc}:/opt/keycloak/providers/link.jar")
    docker("cp", str(realm.parent), f"{kc}:/opt/keycloak/data/")
    docker("cp", str(folder / "identity"), f"{kc}:/opt/keycloak/themes/identity")
    issuer = start(kc, 8080) + "/realms/" + CLIENT
    wait_for(lambda: http.get(issuer + "/.well-known/openid-configuration", timeout=3).ok)
    return mail, issuer, inbox, int(smtp.split(":")[1])


def follow(agent, link, issuer):
    for _ in range(6):
        response = agent.get(link, max_redirects=0, timeout=15000)
        if response.status not in (302, 303):
            return None, response.status
        link = response.headers.get("location", "")
        if link.startswith(CALLBACK + "?"):
            return parse_qs(urlsplit(link).query), response.status
        if not link.startswith(issuer + "/"):
            raise ValueError("unexpected host")
    raise RuntimeError("redirect loop")


def confirm(context, issuer, inbox, port, url, link):
    def write(obj):
        bridge.stdin.write(json.dumps(obj) + "\n")
        bridge.stdin.flush()

    def read():
        if not select.select([bridge.stdout], [], [], 12)[0]:
            raise TimeoutError("relay not ready")
        return json.loads(bridge.stdout.readline())

    with ExitStack() as stack:
        bridge = stack.enter_context(subprocess.Popen(
            ["node", str(Path(__file__).with_suffix(".mjs"))],
            stdout=subprocess.PIPE, stdin=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True))
        stack.callback(bridge.terminate)
        definition = dict(url=issuer.split("/realms/")[0], realm=CLIENT, clientId=CLIENT, redirectUri=CALLBACK)
        write(dict(definition=definition, authorization=url, recipient=ADDRESS, link=link))
        envelope = read()
        assert envelope["to"] == ADDRESS
        assert envelope["url"].startswith(CALLBACK + "#idpass_link=")
        assert link not in envelope["url"]
        message = EmailMessage()
        message["From"] = "noreply@example.test"
        message["To"] = ADDRESS
        message["Subject"] = "idpass"
        message.set_content(envelope["url"])
        with smtplib.SMTP("127.0.0.1", port, timeout=10) as transport:
            transport.send_message(message)
        messages = wait_for(lambda: http.get(inbox + "/api/v1/messages", timeout=5).json()["messages"])
        assert len(messages) == 1
        body = http.get(inbox + "/api/v1/message/" + messages[0]["ID"], timeout=5).json()["Text"].strip()
        assert body == envelope["url"]
        write({"url": body})
        assert read() == {"previewDenied": True}
        print("idpass bağlantısının önizlemesi reddedildi.", flush=True)
        write({"confirm": True})
        assert read() == {"open": link}
        params, status = follow(context.request, link, issuer)
        assert params and status in (302, 303)
        callback = CALLBACK + "?" + urlencode(params, doseq=True)
        write({"callback": callback})
        assert read() == {"callback": callback, "secondDenied": True}
        assert bridge.wait(timeout=10) == 0
        print("idpass yalnız ilk onaya izin verdi.", flush=True)
        return params


def exercise(mail, issuer, inbox, port):
    def mailbox():
        return http.get(mail + "/api/v1/messages", timeout=5).json()["messages"]

    baseline = {m["ID"] for m in mailbox()}
    with sync_playwright() as engine:
        browser = engine.chromium.launch(executable_path=os.getenv("IDPASS_CHROME"))
        context = browser.new_context()
        page = context.new_page()
        page.set_default_timeout(20000)
        verifier = secrets.token_urlsafe(48)
        app = OAuth2Session(CLIENT, redirect_uri=CALLBACK, scope="openid email",
                            token_endpoint_auth_method="none", code_challenge_method="S256")
        app.trust_env = False
        endpoint = issuer + "/protocol/openid-connect/"
        url, state = app.create_authorization_url(endpoint + "auth", code_verifier=verifier,
                                                 response_mode="query", nonce=secrets.token_urlsafe(32))
        page.goto(url)
        page.locator('input[name="email"]').fill(ADDRESS)
        page.locator('form [type=submit]').first.click()
        page.wait_for_load_state("networkidle")
        message = wait_for(lambda: next((m for m in mailbox() if m["ID"] not in baseline), None))
        assert [x["Address"] for x in message["To"]] == [ADDRESS]
        body = http.get(mail + "/api/v1/message/" + message["ID"], timeout=5).json()["Text"]
        link, = re.findall(r"https?://\S+", body)
        assert link.startswith(issuer + "/login-actions/")
        print("1. SMTP iletisi deneme kutusuna ulaştı.", flush=True)
        other = browser.new_context()
        preview, status = follow(other.request, link, issuer)
        assert preview is None and status in (400, 403)
        print("2. Başka tarayıcıdaki önizleme reddedildi.", flush=True)
        params = confirm(context, issuer, inbox, port, url, link)
        assert params.get("state") == [state] and params.get("iss") == [issuer]
        assert len(params["code"]) == 1
        # The device link can return a code. It must not grant a token before consent.
        before = http.post(endpoint + "token", data={
            "client_id": CLIENT, "grant_type": "authorization_code", "code": params["code"][0],
            "redirect_uri": CALLBACK, "code_verifier": verifier,
        }, timeout=10, allow_redirects=False)
        assert before.status_code == 400
        denial = before.json()
        assert denial.get("error") == "invalid_scope"
        assert "consent" in denial.get("error_description", "").lower()
        assert "access_token" not in denial and "id_token" not in denial
        print("Onaydan önce erişim verilmedi.", flush=True)
        verifier = secrets.token_urlsafe(48)
        url, state = app.create_authorization_url(endpoint + "auth", code_verifier=verifier, prompt="consent")
        await_consent = context.new_page()
        await_consent.set_default_timeout(8000)
        await_consent.goto(url)
        form = await_consent.locator('form:has([name=accept])')
        action = form.evaluate("form => form.action")
        assert action.startswith(issuer + "/login-actions/")
        data = form.evaluate("(form) => Object.fromEntries(new FormData(form))")
        data["accept"] = "Yes"
        response = context.request.post(action, form=data, max_redirects=0)
        target = response.headers.get("location", "")
        assert target.startswith(CALLBACK + "?")
        params = parse_qs(urlsplit(target).query)
        assert params.get("state") == [state] and params.get("iss") == [issuer]
        code, = params["code"]
        print("Onay verildi.", flush=True)
        tokens = app.fetch_token(endpoint + "token", code=code, code_verifier=verifier, timeout=10)
        assert tokens.get("access_token")
        profile = app.get(endpoint + "userinfo", timeout=8).json()
        assert profile["email"] == ADDRESS and profile["email_verified"] is True
        print("3. İlk tarayıcıdaki kullanıcı parolasız doğrulandı.", flush=True)
        replay, status = follow(context.request, link, issuer)
        assert not (replay and "code" in replay) and status in (400, 403)
        print("4. İkinci kullanım reddedildi.", flush=True)
        browser.close()


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2:
        sys.exit("python tests/id-p299.py keycloak-magic-link.jar")
    try:
        with ExitStack() as stack:
            exercise(*provision(stack, Path(sys.argv[1])))
    except Exception as exc:
        # URLs and exception bodies may contain secrets.
        sys.exit("Deneme başarısız. Hata türü " + type(exc).__name__)
