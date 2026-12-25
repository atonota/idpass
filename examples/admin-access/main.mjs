// Browser entry. Keycloak settings come strictly from fixed page meta tags, never from query parameters.
import Keycloak from 'keycloak-js'
import {mountAdminPanel} from './page.mjs'

const meta = name => document.querySelector(`meta[name="${name}"]`)?.content ?? ''

mountAdminPanel(Keycloak, {
  url: meta('idpass-url'),
  realm: meta('idpass-realm'),
  clientId: meta('idpass-client'),
})
