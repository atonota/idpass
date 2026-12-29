import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {mkdtempSync, readFileSync, readdirSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'
import {fileURLToPath} from 'node:url'

// Renders every idpass email with the FreeMarker and message classes of Keycloak 26.8.
// The renderer runs inside the Keycloak image. Files go in and out with docker cp,
// so the test also works where folder mounts are not shared with the container runtime.
//
// IDPASS_EMAIL_KEYCLOAK  optional Keycloak image, default quay.io/keycloak/keycloak:26.8.2
// The test never pulls an image. When Docker or the image is missing, the test is skipped.
// A skipped test is not a pass.

const KEYCLOAK = process.env.IDPASS_EMAIL_KEYCLOAK ?? 'quay.io/keycloak/keycloak:26.8.2'
const docker = (...args) => execFileSync('docker', args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']}).trim()

const skip = (() => {
  try { docker('version', '--format', '{{.Server.Version}}') } catch { return 'Docker yok. Şablonlar Keycloak ile oluşturulmadı.' }
  try { docker('image', 'inspect', KEYCLOAK) } catch { return `${KEYCLOAK} imajı yok. Şablonlar Keycloak ile oluşturulmadı.` }
  return false
})()

const theme = fileURLToPath(new URL('../theme/email', import.meta.url))
const renderer = fileURLToPath(new URL('./email-render/Render.java', import.meta.url))

function render() {
  const out = mkdtempSync(join(tmpdir(), 'idpass-email-'))
  const script = 'cd /tmp && CP=$(ls /opt/keycloak/lib/lib/main/*.jar | tr "\\n" ":") && java -cp "$CP" Render.java email /tmp/out'
  const id = docker('create', '--network', 'none', '--entrypoint', 'sh', KEYCLOAK, '-c', script)
  try {
    docker('cp', theme, `${id}:/tmp/email`)
    docker('cp', renderer, `${id}:/tmp/Render.java`)
    let log = ''
    try { log = docker('start', '-a', id) } catch (error) { log = String(error.stdout ?? '') + String(error.stderr ?? '') }
    try { docker('cp', `${id}:/tmp/out/.`, out) } catch {}
    return {out, log}
  } finally {
    docker('rm', '-f', id)
  }
}

test('Keycloak renders every idpass email without errors', {skip, timeout: 300_000}, () => {
  const {out, log} = render()
  try {
    assert.match(log, /^OK$/m, log)
    const files = readdirSync(out)
    const read = name => readFileSync(join(out, name), 'utf8')
    assert.ok(files.length >= 100, `${files.length} files`)
    for (const name of files) {
      const body = read(name)
      assert.doesNotMatch(body, /\$\{|atCredential\.|<#|\bat[A-Z][A-Za-z]+\b/, name)
    }
    // A security notice shows a readable Turkish date and the network address.
    assert.match(read('tr-event-update_password.txt'), /Zaman: \d{1,2} Aralık 2026, saat \d{2}:\d{2} \(UTC saatiyle\)/)
    assert.match(read('tr-event-update_password.txt'), /203\.0\.113\.24/)
    // An unknown sign-in method falls back to a readable name.
    assert.match(read('tr-event-remove_credential-bilinmeyen.txt'), /Kaldırılan yöntem: Bir giriş yöntemi/)
    assert.match(read('tr-event-update_credential-webauthn-passwordless.html'), /Değişen yöntem: Geçiş anahtarı/)
    // An action email has one button and the same link as plain text.
    const reset = read('tr-password-reset.html')
    assert.equal(reset.match(/<a href=/g)?.length, 2)
    assert.match(reset, /Yeni parola belirleyin/)
    // English messages come from the English bundle.
    assert.match(read('en-email-update-confirmation.html'), /Verify your new email address/)
    for (const lang of ['tr', 'en']) {
      const base = `${lang}-email-verification-with-code`
      const html = read(base + '.html')
      const text = read(base + '.txt')
      assert.match(html, /<span\b[^>]*>002915<\/span>/)
      assert.match(text, /^002915$/m)
      for (const body of [html, text]) {
        assert.equal(body.match(/002915/g)?.length, 1)
        assert.match(body, lang === 'tr' ? /kopyalayın/ : /copy/i)
      }
    }
  } finally {
    rmSync(out, {recursive: true, force: true})
  }
})
