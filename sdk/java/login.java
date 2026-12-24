package dev.idpass;

import java.net.URI;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2LoginAuthenticationFilter;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

/**
 * Standalone Spring Security 7 login. Scan dev.idpass and configure idpass.issuer
 * (Keycloak realm URL), idpass.client-id (public client) and idpass.callback
 * (registered HTTPS URL ending in /login/oauth2/code/idpass). Start login at
 * /oauth2/authorization/idpass. Keep the HTTP session across the redirect. POST /logout
 * also ends the Keycloak session, so the next login asks for the password again.
 */
@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
class IdpassLogin {
    private static final String CALLBACK_PATH = "/login/oauth2/code/idpass";

    @Bean
    ClientRegistrationRepository idpassClients(
            @Value("${idpass.issuer}") String issuer,
            @Value("${idpass.client-id}") String clientId,
            @Value("${idpass.callback}") String callback) {
        URI realm = URI.create(issuer);
        URI redirect = URI.create(callback);
        if (!trustedTransport(realm) || issuer.endsWith("/") || !trustedTransport(redirect)
                || !CALLBACK_PATH.equals(redirect.getRawPath()) || clientId.isBlank()) {
            throw new IllegalArgumentException("Invalid idpass client configuration");
        }

        String endpoints = issuer + "/protocol/openid-connect/";
        ClientRegistration registration = ClientRegistration.withRegistrationId("idpass")
                .clientId(clientId)
                // Public authorization-code clients use Spring's S256 PKCE resolver.
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .scope("openid")
                .redirectUri(callback)
                .issuerUri(issuer)
                .authorizationUri(endpoints + "auth")
                .tokenUri(endpoints + "token")
                .jwkSetUri(endpoints + "certs")
                .providerConfigurationMetadata(Map.of("end_session_endpoint", endpoints + "logout"))
                .build();
        return new InMemoryClientRegistrationRepository(registration);
    }

    private static boolean trustedTransport(URI uri) {
        return uri.getHost() != null && uri.getRawUserInfo() == null
                && uri.getRawQuery() == null && uri.getRawFragment() == null
                && ("https".equals(uri.getScheme())
                    || ("http".equals(uri.getScheme()) && "127.0.0.1".equals(uri.getHost())));
    }

    // Spring reads the first value for each parameter. Reject ambiguity before redeeming the code.
    private static boolean validCallback(HttpServletRequest request, ClientRegistration client) {
        String issuer = request.getParameter("iss");
        String code = request.getParameter("code");
        String state = request.getParameter("state");
        return "GET".equals(request.getMethod())
                && client.getRedirectUri().equals(request.getRequestURL().toString())
                && request.getParameterMap().values().stream().allMatch(values -> values.length == 1)
                && code != null && !code.isBlank() && state != null && !state.isBlank()
                && request.getParameter("error") == null
                && (issuer == null || client.getProviderDetails().getIssuerUri().equals(issuer));
    }

    @Bean
    SecurityFilterChain idpassChain(HttpSecurity http, ClientRegistrationRepository clients) throws Exception {
        var client = clients.findByRegistrationId("idpass");
        var callbacks = PathPatternRequestMatcher.withDefaults().matcher("/login/oauth2/code/**");
        return http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .addFilterBefore((request, response, chain) -> {
                    var incoming = (HttpServletRequest) request;
                    if (callbacks.matches(incoming) && !validCallback(incoming, client)) {
                        ((HttpServletResponse) response).sendError(401);
                        return;
                    }
                    chain.doFilter(request, response);
                }, OAuth2LoginAuthenticationFilter.class)
                .oauth2Login(login -> login.redirectionEndpoint(endpoint -> endpoint.baseUri(CALLBACK_PATH))
                        .defaultSuccessUrl("/", true)
                        .failureHandler((request, response, error) -> response.sendError(401)))
                // Without this the Keycloak SSO cookie silently signs the person in again after logout.
                .logout(logout -> logout.logoutSuccessHandler(new OidcClientInitiatedLogoutSuccessHandler(clients)))
                .build();
    }
}
