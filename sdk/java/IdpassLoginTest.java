package dev.idpass;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.util.UriComponentsBuilder;

class IdpassLoginTest {
    private static final String CALLBACK = "https://app.example/login/oauth2/code/idpass";

    @ParameterizedTest
    @ValueSource(strings = {"valid", "validWithoutIss", "state", "signature", "issuer", "audience", "expiry", "nonce",
            "wrongPath", "wrongHost", "wrongPort", "wrongIss", "duplicateCode", "duplicateState", "duplicateIss", "errorWithCode"})
    void verifySession(String scenario) throws Exception {
        var provider = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String issuer = "http://127.0.0.1:" + provider.getAddress().getPort();
        var exchanges = new AtomicInteger();
        try (var context = new AnnotationConfigWebApplicationContext()) {
            context.setServletContext(new MockServletContext());
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "idpass.issuer", issuer, "idpass.client-id", "demo", "idpass.callback", CALLBACK)));
            context.register(IdpassLogin.class);
            context.refresh();
            var mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
            var start = mvc.perform(get("https://app.example/oauth2/authorization/idpass")).andReturn();
            String target = start.getResponse().getRedirectedUrl();
            assertNotNull(target);
            assertTrue(target.startsWith(issuer + "/protocol/openid-connect/auth?"));
            var params = UriComponentsBuilder.fromUriString(target).build().getQueryParams();
            assertEquals(CALLBACK, URLDecoder.decode(params.getFirst("redirect_uri"), UTF_8));
            assertEquals("code", params.getFirst("response_type"));
            assertEquals("S256", params.getFirst("code_challenge_method"));
            String challenge = params.getFirst("code_challenge");
            String nonce = params.getFirst("nonce");
            String state = URLDecoder.decode(params.getFirst("state"), UTF_8);
            assertNotNull(nonce);
            assertFalse(state.isBlank());

            RSAKey key = new RSAKeyGenerator(2048).keyID("demo").generate();
            String token = sign(key, issuer, nonce, scenario);
            provider.createContext("/protocol/openid-connect/certs", request ->
                    reply(request, 200, new JWKSet(key.toPublicJWK()).toString()));
            provider.createContext("/protocol/openid-connect/token", request -> {
                exchanges.incrementAndGet();
                var form = UriComponentsBuilder.newInstance()
                        .query(new String(request.getRequestBody().readAllBytes(), UTF_8)).build().getQueryParams();
                if (!"POST".equals(request.getRequestMethod()) || !"demo-code".equals(form.getFirst("code"))
                        || !challenge.equals(s256(form.getFirst("code_verifier")))) {
                    reply(request, 400, "{\"error\":\"invalid_grant\"}");
                    return;
                }
                reply(request, 200, "{\"access_token\":\"sample\",\"token_type\":\"Bearer\",\"expires_in\":300,"
                        + "\"id_token\":\"" + token + "\"}");
            });
            provider.start();
            String destination = switch (scenario) {
                case "wrongPath" -> CALLBACK.replace("/code/idpass", "/code/other");
                case "wrongHost" -> CALLBACK.replace("app.example", "other.example");
                case "wrongPort" -> CALLBACK.replace("app.example", "app.example:8443");
                default -> CALLBACK;
            };
            // MockMvc otherwise keeps port 80 on HTTPS requests without an explicit port.
            var callback = get(destination).with(request -> {
                        if (!scenario.equals("wrongPort")) request.setServerPort(443);
                        return request;
                    })
                    .session((MockHttpSession) start.getRequest().getSession())
                    .queryParam("code", "demo-code")
                    .queryParam("state", scenario.equals("state") ? "wrong" : state);
            if (!scenario.equals("validWithoutIss")) {
                callback.queryParam("iss", scenario.equals("wrongIss") ? "https://other.example" : issuer);
            }
            switch (scenario) {
                case "duplicateCode" -> callback.queryParam("code", "another-code");
                case "duplicateState" -> callback.queryParam("state", "another-state");
                case "duplicateIss" -> callback.queryParam("iss", "https://other.example");
                case "errorWithCode" -> callback.queryParam("error", "access_denied");
            }
            var result = mvc.perform(callback).andReturn();
            assertEquals(destination, result.getRequest().getRequestURL().toString());
            var session = result.getRequest().getSession(false);
            var security = session == null ? null : (SecurityContext) session.getAttribute(
                    HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
            int expectedExchanges = switch (scenario) {
                case "valid", "validWithoutIss", "signature", "issuer", "audience", "expiry", "nonce" -> 1;
                default -> 0;
            };
            assertEquals(expectedExchanges, exchanges.get(), scenario);
            if (scenario.equals("valid") || scenario.equals("validWithoutIss")) {
                assertEquals(302, result.getResponse().getStatus());
                assertNotNull(security);
                assertTrue(security.getAuthentication().isAuthenticated());
                var user = assertInstanceOf(OidcUser.class, security.getAuthentication().getPrincipal());
                assertEquals("demo-user", user.getSubject());
            } else {
                assertEquals(401, result.getResponse().getStatus());
                assertNull(security);
            }
        } finally {
            provider.stop(0);
        }
    }

    private static String sign(RSAKey key, String issuer, String nonce, String scenario) throws Exception {
        Instant now = Instant.now();
        var claims = new JWTClaimsSet.Builder().subject("demo-user")
                .issuer(scenario.equals("issuer") ? "https://other.example" : issuer)
                .audience(scenario.equals("audience") ? "other" : "demo")
                .issueTime(Date.from(now.minusSeconds(600)))
                .expirationTime(Date.from(now.plusSeconds(scenario.equals("expiry") ? -300 : 300)))
                .claim("nonce", scenario.equals("nonce") ? "wrong" : nonce).build();
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("demo").build(), claims);
        jwt.sign(new RSASSASigner(scenario.equals("signature") ? new RSAKeyGenerator(2048).generate() : key));
        return jwt.serialize();
    }

    private static String s256(String verifier) throws IOException {
        if (verifier == null) return "";
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(UTF_8)));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException(e);
        }
    }

    private static void reply(HttpExchange request, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(UTF_8);
        request.getResponseHeaders().set("Content-Type", "application/json");
        request.sendResponseHeaders(status, bytes.length);
        try (var body = request.getResponseBody()) {
            body.write(bytes);
        }
    }
}
