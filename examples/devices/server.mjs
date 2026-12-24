// A small local server for the device center example.
// It needs a Keycloak test realm. Never point it at live users.
//   IDPASS_URL       Keycloak address, for example http://127.0.0.1:8080
//   IDPASS_REALM     test realm name
//   IDPASS_EVENTS_CLIENT and IDPASS_EVENTS_SECRET: a service account client with the view-events role.
// The secret is read from the environment only and is never written to a file or the page.
import {createServer} from 'node:http'
import {Readable} from 'node:stream'
import {KeycloakEntryVerifier} from '@atonota/idpass/account/entry'
import {createDeviceCenter} from './page.mjs'

const {IDPASS_URL: baseUrl, IDPASS_REALM: realm, IDPASS_EVENTS_CLIENT: client, IDPASS_EVENTS_SECRET: secret} = process.env
if (!baseUrl || !realm || !client || !secret) {
  console.error('IDPASS_URL, IDPASS_REALM, IDPASS_EVENTS_CLIENT ve IDPASS_EVENTS_SECRET değerlerini verin.')
  process.exit(1)
}
const issuer = baseUrl.replace(/\/+$/, '') + '/realms/' + encodeURIComponent(realm)
const verifier = new KeycloakEntryVerifier({issuer, clientId: 'idpass-account'})

// Asks Keycloak for a short service token each time. The token is not kept.
async function serviceToken() {
  const response = await fetch(issuer + '/protocol/openid-connect/token', {
    method: 'POST', redirect: 'error', cache: 'no-store',
    headers: {'content-type': 'application/x-www-form-urlencoded', accept: 'application/json'},
    body: new URLSearchParams({grant_type: 'client_credentials', client_id: client, client_secret: secret}),
  })
  if (!response.ok) throw new Error('Hizmet anahtarı alınamadı')
  return (await response.json()).access_token
}

const handle = createDeviceCenter({
  baseUrl, realm, verifyAccessToken: token => verifier.verifyAccessToken(token), serviceToken,
})

const port = 5174
createServer(async (incoming, outgoing) => {
  const request = new Request(new URL(incoming.url, `http://127.0.0.1:${port}`), {
    method: incoming.method,
    headers: Object.entries(incoming.headers).flatMap(([name, value]) => [value].flat().map(item => [name, item])),
    body: ['GET', 'HEAD'].includes(incoming.method) ? undefined : Readable.toWeb(incoming),
    duplex: 'half',
  })
  const response = await handle(request)
  outgoing.writeHead(response.status, Object.fromEntries(response.headers))
  outgoing.end(Buffer.from(await response.arrayBuffer()))
}).listen(port, '127.0.0.1', () => console.log(`http://127.0.0.1:${port}/devices`))
