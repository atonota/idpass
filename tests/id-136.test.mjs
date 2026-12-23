import assert from 'node:assert/strict'
import test from 'node:test'
import * as frappe from '@atonota/idpass/frappe'

const connect = client => frappe.fromFrappe(client, {}, {returnTo: 'http://localhost:5173/'})

test('ID-136-A giriş sayfasına bağlantı hatasının yalnız güvenli kodu iletilir', async () => {
  const app = connect({init: async () => { throw new Error('private-session') }})
  const events = []
  const off = frappe.onFrappeError(app, (...args) => events.push(args))
  await assert.rejects(app.start(), /başlatılamadı/)
  assert.deepEqual(events, [['login_failed']])
  off()
  app.close()
})

test('ID-136-B ayrılan sayfa yeni hataları almaz, diğer dinleyici çalışır', async () => {
  const app = connect({init: async () => false, login: async () => { throw new Error('private') }})
  const closed = [], open = []
  const detach = frappe.onFrappeError(app, code => closed.push(code))
  frappe.onFrappeError(app, code => open.push(code))
  await app.start()
  await assert.rejects(app.login())
  detach()
  await assert.rejects(app.login())
  assert.deepEqual(closed, ['login_failed'])
  assert.deepEqual(open, ['login_failed', 'login_failed'])
  app.close()
})
