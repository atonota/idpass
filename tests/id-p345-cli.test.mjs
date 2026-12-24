import test from 'node:test'
import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'

const command = fileURLToPath(new URL('../rehearse-directory.mjs', import.meta.url))
const sample = {
  target: 'ikinci-kurum',
  entries: [
    {entryUUID: 'a', uid: 'bir', mail: 'ortak@example.test'},
    {entryUUID: 'b', uid: 'iki', mail: 'ortak@example.test'},
  ],
  roles: {a: ['okuma'], b: ['yazma']},
}

function run(input) {
  const result = spawnSync(process.execPath, [command], {input, encoding: 'utf8'})
  assert.equal(result.stderr, '')
  return {status: result.status, output: result.stdout}
}

test('ID-P345 komut satırı provasında aynı e-postayı kullanan iki kişi ayrı kalır', () => {
  assert.deepEqual(run(JSON.stringify(sample)), {status: 0, output: '{"ok":true,"people":2}\n'})
})

test('ID-P345 geçersiz provada komut girdiyi göstermeden hata verir', () => {
  const failure = {status: 1, output: '{"ok":false}\n'}
  assert.deepEqual(run(JSON.stringify({...sample, target: 'kurum-dizini'})), failure)
  assert.deepEqual(run(JSON.stringify({...sample, roles: {a: ['okuma']}})), failure)
  assert.deepEqual(run('ortak@example.test'), failure)
})
