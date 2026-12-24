import assert from 'node:assert/strict'
import {test} from 'node:test'
import {existsSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {execFileSync} from 'node:child_process'

function runSwift(body) {
  const dir = mkdtempSync(join(tmpdir(), 'idpass-p314-'))
  try {
    const main = join(dir, 'main.swift')
    writeFileSync(main, `
import Foundation
let issuer = URL(string: "https://sso.example/realms/deneme")!
let now = Date()
func identity(_ nonce: String) -> VerifiedIdentity {
    VerifiedIdentity(issuer: issuer, subject: "deneme", audience: "uygulama", nonce: nonce,
                     expires: now.addingTimeInterval(300))
}
func request(_ id: String) -> LoginRequest {
    LoginRequest(issuer: issuer, clientID: "uygulama", state: "s-" + id, nonce: "n-" + id)
}
let pending = PendingLogin()
${body}
`)
    const executable = join(dir, 'login')
    execFileSync('swiftc', ['-module-cache-path', join(dir, 'modules'), 'sdk/swift/login.swift', main, '-o', executable])
    execFileSync(executable)
  } finally {
    rmSync(dir, {recursive: true, force: true})
  }
}

test('ID-P314: iptal bekleyen girişi temizler ve yeni giriş kabul edilir', () => {
  runSwift(`
let first = request("1")
precondition(pending.begin(first))
pending.cancel(first)
precondition(!pending.isWaiting)
let second = request("2")
precondition(pending.begin(second))
precondition(pending.finish(second, state: "s-2", identity: identity("n-2"), now: now) == "deneme")
precondition(!pending.isWaiting)
`)
})

test('ID-P314: iptal edilen girişin geç dönüşü ve ikinci paralel giriş reddedilir', () => {
  runSwift(`
let first = request("1")
precondition(pending.begin(first))
precondition(!pending.begin(request("x")))
pending.cancel(first)
precondition(first.accept(state: "s-1", identity: identity("n-1"), now: now) == nil)
let second = request("2")
precondition(pending.begin(second))
precondition(pending.finish(first, state: "s-1", identity: identity("n-1"), now: now) == nil)
precondition(pending.isWaiting)
pending.cancel(request("baska"))
precondition(pending.isWaiting)
precondition(pending.finish(second, state: "s-1", identity: identity("n-2"), now: now) == nil)
precondition(!pending.isWaiting)
`)
})

const example = 'sdk/swift/example/IdpassOrnek.xcodeproj'
const xcode = process.platform === 'darwin' && (() => {
  try { execFileSync('xcodebuild', ['-version'], {stdio: 'ignore'}); return true } catch { return false }
})()

test('ID-P314: Swift örneği yerel paketi kullanan iOS uygulaması olarak derlenir', {skip: !xcode && 'xcodebuild yok'}, () => {
  assert.ok(existsSync(example))
  const dir = mkdtempSync(join(tmpdir(), 'idpass-p314-build-'))
  try {
    const output = execFileSync('xcodebuild', ['-project', example, '-scheme', 'IdpassOrnek',
      '-destination', 'generic/platform=iOS Simulator', '-derivedDataPath', dir,
      'CODE_SIGNING_ALLOWED=NO', 'build'], {encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 600000})
    assert.match(output, /\*\* BUILD SUCCEEDED \*\*/)
  } finally {
    rmSync(dir, {recursive: true, force: true})
  }
})
