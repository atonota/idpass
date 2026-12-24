import {test} from 'node:test'
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {execFileSync} from 'node:child_process'

test('ID-194: Swift validates the callback before accepting an identity', () => {
  const dir = mkdtempSync(join(tmpdir(), 'idpass-swift-'))
  try {
    const main = join(dir, 'main.swift')
    writeFileSync(main, `
import Foundation
let issuer = URL(string: "https://sso.example/realms/ada")!
let now = Date()
func identity(_ nonce: String = "n") -> VerifiedIdentity {
    VerifiedIdentity(issuer: issuer, subject: "demo", audience: "portal", nonce: nonce,
                     expires: now.addingTimeInterval(300))
}
let request = LoginRequest(issuer: issuer, clientID: "portal", state: "s", nonce: "n")
precondition(request.accept(state: "s", identity: identity(), now: now) == "demo")
precondition(request.accept(state: "s", identity: identity(), now: now) == nil)
for (state, nonce) in [("other","n"), ("s","foreign")] {
    let bad = LoginRequest(issuer: issuer, clientID: "portal", state: "s", nonce: "n")
    precondition(bad.accept(state: state, identity: identity(nonce), now: now) == nil)
}
let late = LoginRequest(issuer: issuer, clientID: "portal", state: "s", nonce: "n")
precondition(late.accept(state: "s", identity: identity(), now: now.addingTimeInterval(301)) == nil)
`)
    const executable = join(dir, 'login')
    execFileSync('swiftc', ['-module-cache-path', join(dir, 'modules'), 'sdk/swift/login.swift', main, '-o', executable])
    execFileSync(executable)
  } finally {
    rmSync(dir, {recursive: true, force: true})
  }
})
