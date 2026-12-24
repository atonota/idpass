import {IdentityTokenVerifier} from '@atonota/idpass'
import {AppRegistration} from '@atonota/idpass/registration'
import {ReactLogin, useIdpassLogin} from '@atonota/idpass/sdk/react/login'

export function createExampleLogin({app, Keycloak, jose, storage, location, history, now, fetch}) {
  const config = AppRegistration.read(app)
  const verifier = new IdentityTokenVerifier({
    issuer: `${config.url}/realms/${config.realm}`,
    clientId: config.clientId,
    library: jose,
    ...(fetch ? {fetch} : {}),
    ...(now ? {now} : {}),
  })
  return new ReactLogin({
    app: config,
    Keycloak,
    verifier,
    ...(storage ? {storage} : {}),
    ...(location ? {location} : {}),
    ...(history ? {history} : {}),
    ...(now ? {now} : {}),
  })
}

export function ProfileScreen({React, login, onMount}) {
  const session = useIdpassLogin(React, login)
  React.useEffect(() => {
    onMount?.()
  }, [onMount])
  const h = React.createElement
  return h(
    'section',
    {id: 'profil', 'data-status': session.status},
    h('h1', null, 'Profil'),
    session.authenticated
      ? h('p', null, 'Giriş yapan kişi: ', h('span', {id: 'kisi'}, session.identity.subject))
      : h('button', {id: 'giris', type: 'button', onClick: () => login.signIn()}, 'Giriş yap'),
  )
}

export function SettingsScreen({React}) {
  const h = React.createElement
  return h(
    'section',
    {id: 'ayarlar'},
    h('h1', null, 'Ayarlar'),
    h('p', null, 'Uygulama tercihleri bu ekranda yönetilir.'),
  )
}

export function ExampleApp({React, login, onProfileMount}) {
  const [screen, setScreen] = React.useState('profil')
  const h = React.createElement
  return h(
    'main',
    null,
    h(
      'nav',
      null,
      h('button', {id: 'ekran-profil', type: 'button', onClick: () => setScreen('profil')}, 'Profil'),
      h('button', {id: 'ekran-ayarlar', type: 'button', onClick: () => setScreen('ayarlar')}, 'Ayarlar'),
    ),
    screen === 'profil'
      ? h(ProfileScreen, {React, login, onMount: onProfileMount})
      : h(SettingsScreen, {React}),
  )
}
