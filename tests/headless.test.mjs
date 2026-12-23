import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '../headless.mjs'
const options = {returnTo:'http://localhost:5173/'}
function fixture(overrides = {}, settings = {}) {
  const calls = []
  const adapter = {
    init(config) { calls.push(config); return false },
    login(config) { calls.push(config) },
    register(config) { calls.push(config) },
    logout(config) { calls.push(config) },
    updateToken(time) { calls.push(time) },
    ...overrides
  }
  return {adapter, calls, app: new Idpass(adapter, {...options,...settings})}
}
test('Başlatma tekilleşir ve kullanıcı verisi duruma girmez',async()=>{
  const {app,calls}=fixture({token:'private'})
  await Promise.all([app.start(),app.start()])
  assert.equal(calls.length,1)
  assert.equal(calls[0].pkceMethod,'S256')
  assert.deepEqual(app.state,{status:'guest',authenticated:false})
})
for(const action of ['login','register','logout','refresh']) test(action, async()=>{
  const {app,calls}=fixture()
  await Promise.all([app[action](),app[action]()])
  assert.equal(calls.length,2)
  assert.deepEqual(calls[1],action==='refresh'?30:{redirectUri:options.returnTo})
})
test('Hata gizli kalır, başka işlem başlayabilir',async()=>{
  const {app,adapter}=fixture({login(){throw new Error('private')}})
  await assert.rejects(app.login(), e=>!e.message.includes('private'))
  adapter.login=()=>{}
  await app.login()
  assert.equal(app.state.status,'guest')
})
test('İstemciler ve abonelikler ayrıdır',async()=>{
  const a=fixture(), b=fixture()
  let count=0
  const off=a.app.subscribe(()=>count++)
  off()
  await a.app.start()
  a.adapter.onTokenExpired()
  assert.equal(count,1)
  assert.equal(b.app.state.status,'idle')
  assert.equal(a.app.state.status,'expired')
})
test('Kapanışta geç sonuç ve yeni istek reddedilir',async()=>{
  const {app}=fixture()
  const pending=app.start()
  app.close()
  await pending
  assert.equal(app.state.status,'closed')
  await assert.rejects(app.login())
})
test('Kayıt kapatılabilir ve güvensiz dönüş kabul edilmez',async()=>{
  const {app,calls}=fixture({},{registration:false})
  await assert.rejects(app.register())
  assert.deepEqual(calls,[])
  assert.throws(()=>fixture({},{returnTo:'http://example.test/'}))
})
test('Yerel yapılandırma parola ve örtük girişe kapalıdır',()=>{
  const realm=JSON.parse(readFileSync(new URL('../keycloak.json',import.meta.url)))
  const [client]=realm.clients
  assert.equal(client.directAccessGrantsEnabled,false)
  assert.equal(client.implicitFlowEnabled,false)
  assert.equal(client.attributes['pkce.code.challenge.method'],'S256')
  assert.deepEqual(client.redirectUris,[options.returnTo])
  assert.ok(realm.verifyEmail && realm.bruteForceProtected)
})
