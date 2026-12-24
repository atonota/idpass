import {IdentityTokenVerifier} from '@atonota/idpass'
import {AppRegistration} from '@atonota/idpass/registration'
import {VueLogin, useIdpassLogin} from '@atonota/idpass/sdk/vue/login'

// Clean Vue 3 example consuming @atonota/idpass and @atonota/idpass/sdk/vue/login.
// No token or secret enters Vue state; closing Profile disposes its scope subscription.
export function createExampleApp({
  Vue,
  Keycloak,
  jose,
  app,
  fetch,
  cooldownMs,
  storage,
  location,
  history,
  now,
} = {}) {
  if (!Vue || typeof Vue.createApp !== 'function' || typeof Vue.defineComponent !== 'function' ||
      typeof Vue.h !== 'function' || typeof Vue.ref !== 'function') {
    throw new TypeError('Vue çalışma zamanı zorunlu')
  }
  const config = AppRegistration.read(app)
  const verifier = new IdentityTokenVerifier({
    issuer: `${config.url}/realms/${config.realm}`,
    clientId: config.clientId,
    library: jose,
    ...(fetch ? {fetch} : {}),
    ...(cooldownMs !== undefined ? {cooldownMs} : {}),
  })
  const login = new VueLogin({
    app: config,
    Keycloak,
    verifier,
    ...(storage ? {storage} : {}),
    ...(location ? {location} : {}),
    ...(history ? {history} : {}),
    ...(now ? {now} : {}),
  })
  const renders = []
  const metrics = Object.freeze({
    renders,
    listeners: () => login.listenerCount,
    status: () => login.snapshot.status,
  })
  const {createApp, defineComponent, h, onScopeDispose, ref} = Vue

  const Profile = defineComponent({
    name: 'IdpassProfile',
    setup() {
      let active = true
      onScopeDispose(() => { active = false })
      const session = useIdpassLogin(Vue, login)
      return () => {
        if (!active) return null
        const s = session.value
        renders.push(s.status)
        return h('section', {id: 'profil', 'data-status': s.status}, [
          h('h1', 'Profil'),
          s.authenticated
            ? h('p', ['Giriş yapan kişi: ', h('span', {id: 'kisi'}, s.identity.subject)])
            : h('button', {
                id: 'giris',
                type: 'button',
                onClick: () => (active ? login.signIn() : undefined),
              }, 'Giriş yap'),
        ])
      }
    },
  })

  const Root = defineComponent({
    name: 'IdpassVueExample',
    setup() {
      const open = ref(true)
      return () => h('main', [
        h('nav', [
          h('button', {id: 'kapat', type: 'button', onClick: () => { open.value = false }}, 'Profili kapat'),
          h('button', {id: 'ac', type: 'button', onClick: () => { open.value = true }}, 'Profili aç'),
        ]),
        open.value ? h(Profile) : h('p', {id: 'kapali'}, 'Profil kapalı'),
      ])
    },
  })

  return Object.freeze({
    app: createApp(Root),
    Root,
    Profile,
    login,
    verifier,
    config,
    metrics,
  })
}
