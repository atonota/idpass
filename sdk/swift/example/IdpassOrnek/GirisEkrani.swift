import AppAuth
import Idpass
import SwiftUI
import UIKit

struct GirisEkrani: View {
    @State private var session: OIDExternalUserAgentSession?
    @State private var message = "Giriş yapılmadı."

    var body: some View {
        VStack(spacing: 24) {
            Text(message)
                .multilineTextAlignment(.center)
            if session == nil {
                Button("Giriş yap", action: start)
                    .buttonStyle(.borderedProminent)
            } else {
                Button("Girişi iptal et", role: .cancel) { session?.cancel() }
                    .buttonStyle(.bordered)
            }
        }
        .padding(24)
    }

    private func start() {
        guard let presenting = topController() else {
            message = "Giriş ekranı açılamadı."
            return
        }
        message = "Tarayıcıda giriş bekleniyor."
        session = signIn(issuer: Deneme.issuer, clientID: Deneme.clientID, callback: Deneme.callback,
                         presenting: presenting, verify: verify) { subject in
            session = nil
            message = subject.map { "Giriş başarılı: \($0)" } ?? "Giriş tamamlanmadı. Yeniden deneyebilirsiniz."
        }
    }

    private func topController() -> UIViewController? {
        let scene = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
        var top = scene?.keyWindow?.rootViewController
        while let next = top?.presentedViewController { top = next }
        return top
    }
}

private struct Dogrulama: Decodable {
    let issuer: URL
    let subject: String
    let audience: String
    let nonce: String
    let expires: Date
}

// Sends the ID token to the app backend. The backend checks the signature against the realm keys.
private func verify(idToken: String, issuer: URL, clientID: String) async throws -> VerifiedIdentity {
    var request = URLRequest(url: Deneme.verifier)
    request.httpMethod = "POST"
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.httpBody = try JSONEncoder().encode(["id_token": idToken, "client_id": clientID])
    let (data, response) = try await URLSession.shared.data(for: request)
    guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.userAuthenticationRequired) }
    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601
    let result = try decoder.decode(Dogrulama.self, from: data)
    return VerifiedIdentity(issuer: result.issuer, subject: result.subject, audience: result.audience,
                            nonce: result.nonce, expires: result.expires)
}
