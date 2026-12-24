// Isolated mail relay fixture. Only the worker pipe sees Keycloak's original URL.
// The recipient receives a session-bound idpass fragment instead of that URL.
import {createInterface} from 'node:readline'
import {randomUUID} from 'node:crypto'
import assert from 'node:assert/strict'
import {EmailLinkLogin} from '@atonota/idpass/email-link'

const lines = createInterface({input: process.stdin})[Symbol.asyncIterator]()
const read = async () => JSON.parse((await lines.next()).value)
const reply = value => process.stdout.write(JSON.stringify(value) + '\n')

async function run() {
  const {definition, authorization, recipient, link} = await read()
  const session = randomUUID()
  const transaction = randomUUID()
  const login = new EmailLinkLogin(definition, {
    provider: {
      async begin({issuer, clientId, state, email}) {
        assert.equal(email, recipient)
        assert.ok(link.startsWith(issuer + '/login-actions/'))
        return {issuer, clientId, state, transaction, recipient}
      },
      async redeemOnce(request) {
        assert.equal(request.transaction, transaction)
        reply({open: link})
        return (await read()).callback
      }
    },
    send: async envelope => reply(envelope)
  })
  await login.request(recipient, session, authorization)
  const {url} = await read()
  const key = new URLSearchParams(new URL(url).hash.slice(1)).get('idpass_link')
  assert.ok(key)
  await assert.rejects(login.redeem(key, randomUUID()))
  reply({previewDenied: true})
  assert.equal((await read()).confirm, true)
  const callback = await login.redeem(key, session)
  await assert.rejects(login.redeem(key, session))
  reply({callback, secondDenied: true})
}

try {
  await run()
} catch {
  process.exitCode = 1
} finally {
  process.stdin.destroy()
}
