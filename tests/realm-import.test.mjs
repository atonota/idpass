import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')

test('Keycloak imports the configured realm when the image starts', () => {
  const {realm} = JSON.parse(read('keycloak.json'))
  const image = read('Dockerfile')
  const target = image.match(/^COPY .*keycloak\.json \/opt\/keycloak\/data\/import\/(\S+)$/m)
  assert.equal(target?.[1], realm + '-realm.json')
  assert.match(image, /^CMD .*"--import-realm"/m)
})
