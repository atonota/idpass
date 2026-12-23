FROM quay.io/keycloak/keycloak:26.8.2 AS base
FROM maven:3.9.16-eclipse-temurin-21 AS styles
COPY --from=base /opt/keycloak/lib/lib/main/org.keycloak.keycloak-themes-*.jar /theme-jars/
COPY --from=base /opt/keycloak/lib/lib/main/org.keycloak.keycloak-*.jar /opt/keycloak/lib/lib/main/jakarta.ws.rs*.jar /kc-jars/
COPY theme/login-style /login-style
COPY spi /spi
RUN /login-style/build.sh /theme-jars /out && /spi/build.sh /kc-jars /providers

FROM base
COPY --chown=1000:0 theme/ /opt/keycloak/themes/identity/
COPY --from=styles --chown=1000:0 /out/ /opt/keycloak/themes/identity/login/resources/
COPY --from=styles --chown=1000:0 /providers/idpass-session-reset.jar /opt/keycloak/providers/idpass-session-reset.jar
COPY --chown=1000:0 keycloak.json /opt/keycloak/data/import/idpass-local-realm.json
# update-email: a new address is used only after its link is opened (recovery-codes is enabled by default in Keycloak 26.8).
CMD ["start-dev", "--import-realm", "--features=update-email"]
