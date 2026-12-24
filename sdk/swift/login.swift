import Foundation

// Produced by a trusted OIDC verifier after signature, issuer and audience verification.
public struct VerifiedIdentity {
    let issuer: URL
    let subject: String
    let audience: String
    let nonce: String
    let expires: Date

    public init(issuer: URL, subject: String, audience: String, nonce: String, expires: Date) {
        self.issuer = issuer
        self.subject = subject
        self.audience = audience
        self.nonce = nonce
        self.expires = expires
    }
}

final class LoginRequest {
    let issuer: URL
    let clientID: String
    let state: String
    let nonce: String
    private var consumed = false

    init(issuer: URL, clientID: String, state: String, nonce: String) {
        self.issuer = issuer
        self.clientID = clientID
        self.state = state
        self.nonce = nonce
    }

    func accept(state returned: String?, identity: VerifiedIdentity, now: Date) -> String? {
        guard !consumed else { return nil }
        consumed = true
        guard !state.isEmpty, state == returned, !nonce.isEmpty, identity.nonce == nonce,
              identity.issuer == issuer, identity.audience == clientID, identity.expires > now,
              !identity.subject.isEmpty else { return nil }
        return identity.subject
    }
}

#if os(iOS)
import UIKit
import AppAuth

// Use the registered HTTPS universal link for the associated domain of this app.
// Keep the returned session alive until the completion handler runs.
@available(iOS 17.4, *)
@MainActor
public func signIn(
    issuer: URL, clientID: String, callback: URL, presenting: UIViewController,
    verify: @escaping (String, URL, String) async throws -> VerifiedIdentity,
    completion: @escaping (String?) -> Void
) -> OIDExternalUserAgentSession? {
    for url in [issuer, callback] {
        guard url.scheme == "https", url.host != nil, url.user == nil, url.password == nil,
              url.query == nil, url.fragment == nil else { completion(nil); return nil }
    }
    guard !clientID.isEmpty, !callback.path.isEmpty else { completion(nil); return nil }
    let base = issuer.appendingPathComponent("protocol/openid-connect")
    let config = OIDServiceConfiguration(authorizationEndpoint: base.appendingPathComponent("auth"),
                                         tokenEndpoint: base.appendingPathComponent("token"), issuer: issuer)
    let request = OIDAuthorizationRequest(configuration: config, clientId: clientID, clientSecret: nil,
        scopes: [OIDScopeOpenID], redirectURL: callback, responseType: OIDResponseTypeCode,
        additionalParameters: nil)
    guard let state = request.state, let nonce = request.nonce,
          request.codeChallengeMethod == "S256", request.codeVerifier != nil else {
        completion(nil)
        return nil
    }
    let pending = LoginRequest(issuer: issuer, clientID: clientID, state: state, nonce: nonce)
    return OIDAuthorizationService.present(request, presenting: presenting) { response, error in
        guard error == nil, let response, response.state == state,
              let exchange = response.tokenExchangeRequest() else { completion(nil); return }
        OIDAuthorizationService.perform(exchange) { tokens, error in
            guard error == nil, let rawID = tokens?.idToken else { completion(nil); return }
            Task { @MainActor in
                guard let identity = try? await verify(rawID, issuer, clientID) else {
                    completion(nil)
                    return
                }
                completion(pending.accept(state: response.state, identity: identity, now: Date()))
            }
        }
    }
}
#endif
