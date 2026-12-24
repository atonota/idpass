// Browser entry. Configuration comes strictly from fixed meta tags on the page, never from the URL.
import Keycloak from 'keycloak-js'
import {LoginHelp} from '@atonota/idpass/login-help'
import {mountPage} from './page.mjs'

const meta = name => document.querySelector(`meta[name="${name}"]`)?.content ?? ''

const loginHelp = new LoginHelp({
  general: meta('idpass-help-general'),
  organizations: {
    'kurum-a': meta('idpass-help-kurum-a'),
    'kurum-b': meta('idpass-help-kurum-b'),
  },
})

mountPage(Keycloak, {
  registration: {
    url: meta('idpass-url'),
    realm: meta('idpass-realm'),
    clientId: meta('idpass-client'),
  },
  loginHelp,
})
