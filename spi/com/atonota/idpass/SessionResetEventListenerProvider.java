package com.atonota.idpass;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.keycloak.common.Profile;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Ends a user's previous sessions once a password renewal completes without error.
 * Secrets, tokens, and session identifiers are never written to logs.
 */
public final class SessionResetEventListenerProvider implements EventListenerProvider {
  private final KeycloakSession session;

  public SessionResetEventListenerProvider(KeycloakSession session) {
    this.session = Objects.requireNonNull(session);
  }

  @Override
  public void onEvent(Event event) {
    if (event == null || event.getError() != null || !isPasswordRenewal(event)) {
      return;
    }
    String userId = event.getUserId();
    if (userId == null || userId.isBlank()) {
      return;
    }
    KeycloakContext context = session.getContext();
    RealmModel realm = event.getRealmId() != null
        ? session.realms().getRealm(event.getRealmId())
        : context.getRealm();
    if (realm == null) {
      return;
    }
    UserModel user = session.users().getUserById(realm, userId);
    if (user == null) {
      return;
    }
    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    String keepSessionId = authSession != null && authSession.getParentSession() != null
        ? authSession.getParentSession().getId()
        : event.getSessionId();

    terminatePreviousSessions(realm, user, context, keepSessionId);
  }

  @SuppressWarnings("deprecation")
  private static boolean isPasswordRenewal(Event event) {
    if (event.getType() == EventType.UPDATE_PASSWORD) {
      return true;
    }
    if (event.getType() == EventType.UPDATE_CREDENTIAL) {
      Map<String, String> details = event.getDetails();
      return details != null && "password".equals(details.get("credential_type"));
    }
    return false;
  }

  private void terminatePreviousSessions(
      RealmModel realm, UserModel user, KeycloakContext context, String keepSessionId) {
    List<UserSessionModel> online = session.sessions()
        .getUserSessionsStream(realm, user)
        .filter(candidate -> !Objects.equals(candidate.getId(), keepSessionId))
        .toList();
    for (UserSessionModel target : online) {
      AuthenticationManager.backchannelLogout(
          session,
          realm,
          target,
          context.getUri(),
          context.getConnection(),
          context.getRequestHeaders(),
          true);
    }
    if (Profile.isFeatureEnabled(Profile.Feature.LOGOUT_ALL_SESSIONS_V1)) {
      List<UserSessionModel> offline = session.sessions()
          .getOfflineUserSessionsStream(realm, user)
          .filter(candidate -> !Objects.equals(candidate.getId(), keepSessionId))
          .toList();
      for (UserSessionModel target : offline) {
        AuthenticationManager.backchannelLogout(
            session,
            realm,
            target,
            context.getUri(),
            context.getConnection(),
            context.getRequestHeaders(),
            true);
      }
    }
    if (keepSessionId != null) {
      session.authenticationSessions()
          .removeRootAuthenticationSessionsByAuthenticatedUser(realm, user, keepSessionId);
    }
  }

  @Override
  public void onEvent(AdminEvent event, boolean includeRepresentation) {}

  @Override
  public void close() {}
}
