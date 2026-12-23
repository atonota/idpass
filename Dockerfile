ARG KEYCLOAK_VERSION=26.8.2
FROM quay.io/keycloak/keycloak:${KEYCLOAK_VERSION} AS base
FROM maven:3.9.16-eclipse-temurin-21 AS styles
COPY --from=base /opt/keycloak/lib/lib/main/org.keycloak.keycloak-themes-*.jar /theme-jars/
COPY theme/login-style /login-style
RUN /login-style/build.sh /theme-jars /out

FROM maven:3.9.16-eclipse-temurin-21 AS magiclink
ARG KEYCLOAK_VERSION
ARG MAGICLINK_COMMIT=7b4ee949a39a7ee953987162479ae1da2c57c3cb
ADD --checksum=sha256:fbcf7ec1ce2343d60c79ccdc4bb287e0ecb62b9f82eab181599c27faa8611792 \
    https://github.com/cloudflightio/keycloak-magic-link/archive/${MAGICLINK_COMMIT}.tar.gz /tmp/magiclink.tar.gz
RUN mkdir -p /build && tar -xzf /tmp/magiclink.tar.gz -C /build --strip-components=1 \
    && mvn -q -B -f /build/keycloak-magic-link/pom.xml -DskipTests -Dkeycloak.version=${KEYCLOAK_VERSION} package \
    && cp /build/keycloak-magic-link/target/keycloak-magic-link-*.jar /build/keycloak-magic-link.jar

FROM base
COPY --from=magiclink --chown=1000:0 /build/keycloak-magic-link.jar /opt/keycloak/providers/keycloak-magic-link-7b4ee94.jar
COPY --chown=1000:0 theme/ /opt/keycloak/themes/identity/
COPY --from=styles --chown=1000:0 /out/ /opt/keycloak/themes/identity/login/resources/
COPY --chown=1000:0 keycloak.json /opt/keycloak/data/import/idpass-local-realm.json
CMD ["start-dev", "--import-realm", "--spi-realm-restapi-extension--magiclink-login--enabled=false", "--spi-authenticator--magiclink-continuation--enabled=false"]
