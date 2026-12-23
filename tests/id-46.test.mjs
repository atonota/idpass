import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'

test('Kullanıcı başarısız bir girişten sonra tekrar deneyebilir',async()=>{
  let attempts=0
  const provider={init:async()=>false,login:async()=>{
    if (++attempts===1) throw new Error('provider-private')
    provider.authenticated=true
    provider.tokenParsed={email_verified:true}
  }}
  const app=new Idpass(provider,{returnTo:'http://localhost:5173/'})
  await assert.rejects(app.login(), {message:'Kimlik işlemi tamamlanamadı'})
  assert.equal(app.state.status,'error')
  await app.login()
  assert.equal(app.state.authenticated,true)
  assert.equal(attempts,2)
})
