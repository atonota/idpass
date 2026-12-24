// node rehearse-directory.mjs < sample.json
// Use only approved trial data: {target, entries, roles}. Both organizations use the local mapping.
import {readFileSync} from 'node:fs'
import {DirectoryAccounts, rehearseDirectoryMove} from './directory.mjs'

try {
  const {target, entries, roles} = JSON.parse(readFileSync(0, 'utf8'))
  const realm = JSON.parse(readFileSync(new URL('./keycloak.json', import.meta.url), 'utf8'))
  const from = DirectoryAccounts.fromRealm(realm)
  const to = new DirectoryAccounts({name: target, key: from.key, fields: from.fields})
  const {people} = rehearseDirectoryMove({entries, from, to, roles})
  console.log(JSON.stringify({ok: true, people: people.length}))
} catch {
  // Parser errors can contain parts of the sample.
  console.log(JSON.stringify({ok: false}))
  process.exitCode = 1
}
