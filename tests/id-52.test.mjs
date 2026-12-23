import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass, ProtectedPage} from '@atonota/idpass'
import {claims} from './provider.mjs'

const returnTo = 'http://localhost:5173/'

// Each example gets its own Keycloak stand-in, client and screen.
function trial() {
  const adapter = {
    authenticated: false,
    async init() { Object.assign(adapter, claims('user-1')); adapter.authenticated = true; return true },
    async updateToken() { return true },
    login() {}, logout() {}, clearToken() {},
  }
  const auth = new Idpass(adapter, {returnTo})
  const calls = []
  let finish
  const page = new ProtectedPage(auth, async ({signal}) => {
    calls.push(signal)
    return new Promise(resolve => { finish = resolve })
  })
  const shown = []
  page.subscribe(content => shown.push(content))
  const loading = page.open()
  loading.catch(() => {})
  const started = async () => {
    for (let i = 0; i < 50 && !finish; i++) await new Promise(r => setImmediate(r))
    assert.ok(finish, 'yükleme başlamadı')
  }
  return {auth, page, calls, shown, loading, started, finish: value => finish(value)}
}

test('ID-52-A açık ekranda tamamlanan işlem son durumu ekrana iletir', async () => {
  const run = trial()
  await run.started()
  assert.equal(run.calls[0].aborted, false)

  run.finish('Hesap özeti')

  assert.equal(await run.loading, 'Hesap özeti')
  assert.equal(run.page.content, 'Hesap özeti')
  assert.deepEqual(run.shown, [null, 'Hesap özeti'])
  assert.equal(run.calls[0].aborted, false)
})

test('ID-52-B tamamlanmadan kapatılan ekrana bildirim gitmez', async () => {
  const run = trial()
  await run.started()

  run.page.close()
  assert.equal(run.calls[0].aborted, true, 'kapanan ekranın işlemi durdurulur')
  run.finish('Geç gelen sonuç')

  assert.equal(await run.loading, null)
  assert.equal(run.page.content, null)
  assert.deepEqual(run.shown, [null])
  await assert.rejects(run.page.open(), /Ekran kapalı/)
  assert.throws(() => run.page.subscribe(() => {}), /Ekran kapalı/)

  // Oturum değişimi kapanmış ekrana bildirim göndermez.
  await run.auth.logout()
  assert.deepEqual(run.shown, [null])
})
