// Entry point of the idpass Capacitor sample. Vite builds it into dist for Capacitor.
import {App} from '@capacitor/app'
import {Browser} from '@capacitor/browser'
import {createRemoteJWKSet, jwtVerify} from 'jose'
import {CapacitorLogin, capacitorBrowser} from '@atonota/idpass/sdk/capacitor/login'
import {startApp} from './app.mjs'

const issuer = import.meta.env.VITE_IDPASS_ISSUER
const clientId = import.meta.env.VITE_IDPASS_CLIENT_ID
const redirectUri = import.meta.env.VITE_IDPASS_REDIRECT_URI

const texts = {
  'signed-out': 'Oturum kapalı.',
  waiting: 'Giriş sayfası açıldı. Girişi tarayıcıda tamamlayın.',
  'signed-in': 'Oturum açık.',
  cancelled: 'Giriş tamamlanmadı. İsterseniz yeniden deneyin.',
  failed: 'Giriş doğrulanamadı. Yeniden deneyin.',
  expired: 'Oturum süresi doldu. Yeniden giriş yapın.',
  interrupted: 'Uygulama giriş sırasında kapandı. Yeniden giriş yapın.',
}

const status = document.querySelector('#durum')
const note = document.querySelector('#ileti')
const name = document.querySelector('#hesap')
const button = document.querySelector('#giris')

function show(screen) {
  status.textContent = texts[screen.status]
  note.textContent = screen.message ? texts[screen.message] : ''
  name.textContent = screen.account ? (screen.account.username ?? screen.account.email ?? screen.account.subject) : ''
  button.disabled = screen.status === 'waiting'
  button.hidden = screen.status === 'signed-in'
}

let login
try {
  const keys = createRemoteJWKSet(new URL(`${issuer}/protocol/openid-connect/certs`))
  login = new CapacitorLogin({issuer, clientId, redirectUri,
    verify: (token, options) => jwtVerify(token, keys, options),
    authorize: capacitorBrowser({App, Browser})})
} catch {
  status.textContent = 'Ayar eksik. .env dosyasını .env.example dosyasına göre doldurun.'
  button.hidden = true
}

if (login) {
  const app = await startApp({login, App, redirectUri, show})
  button.addEventListener('click', () => app.signIn())
}
