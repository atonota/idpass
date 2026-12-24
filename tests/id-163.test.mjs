import test from 'node:test'
import assert from 'node:assert/strict'
import {createLogin} from '../sdk/bootstrap.mjs'
const origin='https://portal.example'
const config={issuer:'https://pass.idpass.dev/realms/ada',redirectUri:origin+'/cb',clientId:'portal'}
function fixture(data, status=200) {
  const calls=[]
  class Adapter {
    constructor(values){ calls.push(values) }
    init({pkceMethod}){assert.equal(pkceMethod,'S256');return false}
    login({redirectUri}){calls.push(redirectUri)}
  }
  const login=createLogin(Adapter,{origin,fetch:async (url,options)=>{
    assert.equal(url,'https://api.idpass.dev/v1/apps/portal')
    assert.equal(options.redirect,'error')
    assert.equal(options.credentials,'omit')
    return Response.json(data,{status})
  }})
  return {login,calls}
}
test('ID-163 A: yalnız clientId ile giriş başlar',async()=>{
  const {login,calls}=fixture(config)
  await login('portal')
  assert.deepEqual(calls,[{url:'https://pass.idpass.dev',realm:'ada',clientId:'portal'},config.redirectUri])
})
test('ID-163 B: farklı köken, istemci, sağlayıcı ve sır alanı reddedilir',async()=>{
  for(const change of [{redirectUri:'https://other.example/cb'},{clientId:'other'},{issuer:'https://attacker.example/realms/ada'},{secret:'hidden'},{issuer:config.issuer+'?x'}]){
    const {login,calls}=fixture({...config,...change})
    await assert.rejects(login('portal'))
    assert.deepEqual(calls,[])
  }
  await assert.rejects(fixture(config,403).login('portal'))
  await assert.rejects(fixture(config).login('../portal'))
})

test('ID-163: callback does not start another login', async () => {
  let redirects = 0
  class SignedIn {
    constructor({url, realm, clientId}) {
      Object.assign(this, {authServerUrl: url, realm, clientId})
    }
    init() {
      const claims = {iss: config.issuer, sub: 'user-42', exp: Math.floor(Date.now() / 1000) + 300}
      this.authenticated = true
      this.tokenParsed = {...claims, azp: this.clientId, email_verified: true}
      this.idTokenParsed = {...claims, aud: this.clientId}
      return true
    }
    login() { redirects++ }
  }
  const client = await createLogin(SignedIn, {origin, fetch: async () => Response.json(config)})('portal')
  assert.equal(client.state.authenticated, true)
  assert.equal(redirects, 0)
})
