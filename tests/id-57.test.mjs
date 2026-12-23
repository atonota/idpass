import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'

for (const [locale,expected] of [['tr-TR','tr'],['EN-gb','en'],['de','tr'],['en-us;invalid','tr']]) {
  test('Giriş ve kayıt dili ' + locale, async () => {
    const calls=[]
    const provider={init:async()=>false,login:params=>calls.push(params.locale),register:params=>calls.push(params.locale)}
    const app=new Idpass(provider,{returnTo:'http://localhost:5173/', locale})
    await app.login()
    await app.register()
    assert.deepEqual(calls,[expected,expected])
  })
}
