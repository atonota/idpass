package trial;

// ID-P319: a clean Spring Boot app that depends on the installed sdk/java jar, signs in at a real
// Keycloak and keeps the person in the server-side HTTP session. Runs inside a throwaway container.
// Every account and password is generated for this run only.

import static java.nio.charset.StandardCharsets.UTF_8;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import tools.jackson.databind.json.JsonMapper;

@SpringBootApplication(scanBasePackages = {"dev.idpass", "trial"})
@RestController
public class IdP319 {
    static final String APP = "http://127.0.0.1:8080";
    static final JsonMapper JSON = JsonMapper.builder().build();
    static final HttpClient HTTP = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(10)).build();

    @GetMapping("/")
    Map<String, String> home(@AuthenticationPrincipal OidcUser user) {
        return me(user);
    }

    @GetMapping("/me")
    Map<String, String> me(@AuthenticationPrincipal OidcUser user) {
        return Map.of("sub", user.getSubject(), "name", user.getPreferredUsername());
    }

    @GetMapping("/csrf")
    Map<String, String> csrf(HttpServletRequest request) {
        var token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        return Map.of("name", token.getParameterName(), "value", token.getToken());
    }

    /** One browser: a small cookie jar per host, no automatic redirects. */
    static final class Browser {
        final Map<String, Map<String, String>> jar = new LinkedHashMap<>();

        HttpResponse<String> send(String method, String url, String form) throws Exception {
            var uri = URI.create(url);
            var request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(20));
            var cookies = jar.getOrDefault(uri.getHost(), Map.of());
            if (!cookies.isEmpty()) {
                request.header("Cookie", String.join("; ", cookies.entrySet().stream()
                        .map(c -> c.getKey() + "=" + c.getValue()).toList()));
            }
            if (form != null) request.header("Content-Type", "application/x-www-form-urlencoded");
            var response = HTTP.send(request.method(method, form == null
                    ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(form)).build(),
                    HttpResponse.BodyHandlers.ofString());
            for (String line : response.headers().allValues("Set-Cookie")) {
                String pair = line.split(";", 2)[0];
                int eq = pair.indexOf('=');
                String name = pair.substring(0, eq).trim();
                String value = pair.substring(eq + 1).trim();
                var host = jar.computeIfAbsent(uri.getHost(), h -> new LinkedHashMap<>());
                if (value.isEmpty() || line.toLowerCase().contains("max-age=0")) host.remove(name);
                else host.put(name, value);
            }
            return response;
        }

        HttpResponse<String> get(String url) throws Exception {
            return send("GET", url, null);
        }

        String location(HttpResponse<String> response) {
            return response.headers().firstValue("Location").orElse(null);
        }

        String session() {
            return jar.getOrDefault("127.0.0.1", Map.of()).get("JSESSIONID");
        }
    }

    static final Pattern FORM = Pattern.compile("<form[^>]+action=\"([^\"]*login-actions/authenticate[^\"]*)\"");

    /** Plays the person at the real Keycloak page. Returns the callback URL or what Keycloak showed. */
    static String signIn(Browser browser, String authorize, String username, String password) throws Exception {
        var response = browser.get(authorize);
        for (int step = 0; step < 4; step++) {
            if (response.statusCode() == 302) return browser.location(response);
            var form = FORM.matcher(response.body());
            if (!form.find()) return "page:" + response.statusCode();
            if (password == null) return "page:login-form";
            String body = "username=" + URLEncoder.encode(username, UTF_8)
                    + "&password=" + URLEncoder.encode(password, UTF_8) + "&credentialId=";
            response = browser.send("POST", form.group(1).replace("&amp;", "&"), body);
        }
        return "page:loop";
    }

    static Map<String, Object> me(Browser browser) throws Exception {
        var response = browser.get(APP + "/me");
        var result = new LinkedHashMap<String, Object>();
        result.put("status", response.statusCode());
        if (response.statusCode() == 200) {
            var body = JSON.readTree(response.body());
            result.put("sub", body.get("sub").asString());
            result.put("name", body.get("name").asString());
        } else {
            result.put("location", browser.location(response));
        }
        return result;
    }

    /** Starts at a protected page, signs in at Keycloak, comes back and asks twice who is signed in. */
    static Map<String, Object> journey(Browser browser, String username, String password) throws Exception {
        var result = new LinkedHashMap<String, Object>();
        result.put("before", me(browser));
        var start = browser.get(APP + "/oauth2/authorization/idpass");
        String authorize = browser.location(start);
        if (start.statusCode() != 302 || authorize == null || !authorize.startsWith(env("IDPASS_P319_ISSUER") + "/protocol/openid-connect/auth?")) {
            throw new IllegalStateException("login did not go to Keycloak: " + start.statusCode());
        }
        String back = signIn(browser, authorize, username, password);
        boolean returned = back.startsWith(APP + "/login/oauth2/code/idpass?");
        result.put("keycloak", returned ? "returned" : back);
        if (!returned) return result;
        result.put("returnUrl", back);
        var callback = browser.get(back);
        result.put("callback", callback.statusCode());
        result.put("callbackTarget", browser.location(callback));
        result.put("first", me(browser));
        result.put("second", me(browser));
        return result;
    }

    static String env(String name) {
        String value = System.getenv(name);
        if (value == null || value.isEmpty()) throw new IllegalStateException("missing " + name);
        return value;
    }

    public static void main(String[] args) throws Exception {
        var app = SpringApplication.run(IdP319.class, "--server.address=127.0.0.1", "--server.port=8080",
                "--idpass.issuer=" + env("IDPASS_P319_ISSUER"), "--idpass.client-id=" + env("IDPASS_P319_CLIENT"),
                "--idpass.callback=" + APP + "/login/oauth2/code/idpass", "--spring.main.banner-mode=off");
        var report = new LinkedHashMap<String, Object>();
        report.put("springBoot", SpringApplication.class.getPackage().getImplementationVersion());
        report.put("springSecurity", org.springframework.security.core.SpringSecurityCoreVersion.getVersion());
        report.put("java", System.getProperty("java.version"));
        report.put("subjects", JSON.readTree(env("IDPASS_P319_SUBJECTS")));

        // ID-P319-A: each person is the same person on the second request, and only on their own session.
        var alice = new Browser();
        report.put("alice", journey(alice, "alice", env("IDPASS_P319_ALICE")));
        var bob = new Browser();
        report.put("bob", journey(bob, "bob", env("IDPASS_P319_BOB")));
        report.put("aliceAfterBob", me(alice));

        // ID-P319-B: a wrong password never reaches the app.
        report.put("wrongPassword", journey(new Browser(), "alice", "not-" + env("IDPASS_P319_ALICE")));

        // ID-P319-B: alice ends her session. The old cookie, the old return link and Keycloak's SSO cookie
        // must not open it again.
        String oldSession = alice.session();
        var csrf = JSON.readTree(alice.get(APP + "/csrf").body());
        var logout = alice.send("POST", APP + "/logout", csrf.get("name").asString() + "="
                + URLEncoder.encode(csrf.get("value").asString(), UTF_8));
        report.put("logout", logout.statusCode());
        String target = alice.location(logout);
        report.put("logoutTarget", target == null ? null : target.split("\\?", 2)[0]);
        if (target != null && target.startsWith(env("IDPASS_P319_ISSUER"))) {
            var ended = alice.get(target);
            report.put("keycloakLogout", ended.statusCode());
        }
        report.put("afterLogout", me(alice));
        report.put("oldCookieRestored", oldSession != null);
        alice.jar.computeIfAbsent("127.0.0.1", h -> new LinkedHashMap<>()).put("JSESSIONID", oldSession);
        report.put("oldCookie", me(alice));
        var alicePage = (Map<?, ?>) report.get("alice");
        var replay = alice.get(String.valueOf(alicePage.get("returnUrl")));
        report.put("replayReturn", replay.statusCode());
        report.put("replayReturnTarget", alice.location(replay));
        report.put("afterReplay", me(alice));
        // Same browser, so Keycloak still has its own cookies. A new login must ask for the password again.
        alice.jar.remove("127.0.0.1");
        var again = alice.get(APP + "/oauth2/authorization/idpass");
        report.put("reopen", signIn(alice, alice.location(again), "alice", null).startsWith(APP) ? "returned" : "login-form");

        for (String person : new String[] {"alice", "bob", "wrongPassword"}) {
            ((Map<?, ?>) report.get(person)).remove("returnUrl");
        }
        System.out.println("ID-P319 " + JSON.writeValueAsString(report));
        System.exit(SpringApplication.exit(app));
    }
}
