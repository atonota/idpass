import Foundation

// Replace these example values with the isolated trial Keycloak client.
// Never point this sample at production or a real customer realm.
enum Deneme {
    static let issuer = URL(string: "https://sso.example.org/realms/deneme")!
    static let clientID = "swift-ornek"
    // Registered HTTPS universal link of this app. It must match App.entitlements.
    static let callback = URL(string: "https://telefon.example.org/giris/donus")!
    // Your own backend verifies the ID token signature, issuer, audience and expiry.
    static let verifier = URL(string: "https://telefon.example.org/giris/dogrula")!
}
