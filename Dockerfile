# syntax=docker/dockerfile:1
FROM quay.io/keycloak/keycloak:26.8.2 AS base
FROM maven:3.9.16-eclipse-temurin-21 AS styles
COPY --from=base /opt/keycloak/lib/lib/main/org.keycloak.keycloak-themes-*.jar /theme-jars/
COPY --from=base /opt/keycloak/lib/lib/main/org.keycloak.keycloak-*.jar /opt/keycloak/lib/lib/main/jakarta.ws.rs*.jar /kc-jars/
# The admin network filter reads the caller address from Vert.x through RESTEasy Reactive.
COPY --from=base /opt/keycloak/lib/lib/main/io.vertx.vertx-core-*.jar /opt/keycloak/lib/lib/main/io.quarkus.resteasy.reactive.resteasy-reactive-*.jar /opt/keycloak/lib/lib/main/jakarta.annotation.jakarta.annotation-api-*.jar /kc-jars/
COPY theme/login-style /login-style
COPY spi /spi
RUN /login-style/build.sh /theme-jars /out && /spi/build.sh /kc-jars /providers

FROM base
# Sign in with Apple extension. 1.18 is the first release for Keycloak 26.7 and later.
ADD --checksum=sha256:f9ebd7f211dbadf6816b3291aced0f5e9cee2fd136145ce052c57ca84696380c --chown=1000:0 https://github.com/klausbetz/apple-identity-provider-keycloak/releases/download/1.18.0/apple-identity-provider-1.18.0.jar /opt/keycloak/providers/apple-identity-provider-1.18.0.jar
COPY --chown=1000:0 theme/ /opt/keycloak/themes/identity/
COPY --from=styles --chown=1000:0 /out/ /opt/keycloak/themes/identity/login/resources/
COPY --from=styles --chown=1000:0 /providers/idpass-session-reset.jar /opt/keycloak/providers/idpass-session-reset.jar
# Admin console and admin API answer only callers on IDPASS_ADMIN_NETWORKS (CIDR list).
# Without the setting only loopback may reach them.
# Keep public proxies outside the allowed networks and deny admin paths at the public edge.
COPY --chown=1000:0 keycloak.json /opt/keycloak/data/import/idpass-local-realm.json
# update-email: a new address is used only after its link is opened.
CMD ["start-dev", "--import-realm", "--features=update-email,recovery-codes"]
