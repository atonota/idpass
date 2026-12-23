import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'

const iss='http://localhost:8080/realms/idpass-local'
function provider(overrides={}) {
  const calls=[]
  const client={authServerUrl:'http://localhost:8080',realm:'idpass-local',clientId:'idpass-local',
    init:async()=>false,
    login:async options=>{
      calls.push(options)
      client.authenticated=true
      client.tokenParsed={iss,sub:'user-1',azp:'idpass-local',exp:Math.floor(Date.now()/1000)+60,email_verified:true}
    },
    ...overrides}
  return {client,calls,app:new Idpass(client,{returnTo:'http://localhost:5173/'})}
}

test('Kullanıcı başarısız bir girişten sonra tekrar deneyebilir',async()=>{
  let attempts=0
  const {app,client}=provider()
  const login=client.login
  client.login=async options=>{ if (++attempts===1) throw new Error('provider-private'); await login(options) }
  await assert.rejects(app.login(), {message:'Kimlik işlemi tamamlanamadı'})
  assert.equal(app.state.status,'error')
  await app.login()
  assert.equal(app.state.authenticated,true)
  assert.equal(attempts,2)
})

test('ID-46-A iptal edilen giriş sonrası yeni giriş düğmesi etkinleşir',async()=>{
  // Keycloak 26 returns to the app with error=access_denied and init throws the error object.
  const {app,calls}=provider({init:async()=>{throw {error:'access_denied',error_description:'Kullanıcı iptal etti'}}})
  const seen=[]
  let retry
  app.subscribe(state=>{
    seen.push(state.status)
    // The UI enables its login button on this state and the user clicks it right away.
    if (state.status==='cancelled' && !retry) retry=app.login()
  })
  const state=await app.start()
  assert.equal(state.status,'cancelled')
  assert.ok(retry,'Yeni giriş başlatılamadı')
  await retry
  assert.equal(calls.length,1)
  assert.equal(app.state.authenticated,true)
  assert.deepEqual(seen,['idle','cancelled','login','authenticated'])
})

test('ID-46-A giriş penceresi iptal edilince bekleme kilidi hemen açılır',async()=>{
  let attempts=0
  const {app,client}=provider()
  const login=client.login
  client.login=async options=>{
    if (++attempts===1) throw {error:'access_denied',error_description:'Kullanıcı iptal etti'}
    await login(options)
  }
  let retry
  app.subscribe(state=>{ if (state.status==='cancelled') retry=app.login() })
  await assert.rejects(app.login(), {message:'Giriş iptal edildi'})
  assert.ok(retry,'Yeni giriş düğmesi etkin değil')
  await retry
  assert.equal(attempts,2)
  assert.equal(app.state.authenticated,true)
})

test('ID-46-B özel bilgi içeren hata metni ekrana dönmez',async()=>{
  const secret='ali@example.com token=eyJhbGciOi parola=Gizli123 db=10.0.0.7'
  const views=[]
  const first=provider({init:async()=>{throw {error:'server_error',error_description:secret}}})
  first.app.subscribe(state=>views.push(JSON.stringify(state)))
  const state=await first.app.start()
  assert.equal(state.status,'error')

  const second=provider({login:async()=>{throw new Error(secret)}})
  second.app.subscribe(state=>views.push(JSON.stringify(state)))
  const failure=await second.app.login().catch(error=>error)
  assert.equal(failure.message,'Kimlik işlemi tamamlanamadı')
  assert.equal(second.app.state.status,'error')
  for (const text of [...views,failure.message,String(failure.stack),JSON.stringify(failure)]) {
    for (const part of ['ali@example.com','eyJhbGciOi','Gizli123','10.0.0.7']) assert.ok(!text.includes(part),text)
  }
  // The known error state still allows a new attempt.
  await first.app.login()
  assert.equal(first.app.state.authenticated,true)
})
