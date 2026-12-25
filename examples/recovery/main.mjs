// Browser entry. The Keycloak address, realm and app number come from the page.
import Keycloak from 'keycloak-js'
import {mountRecovery} from './page.mjs'

const meta = name => document.querySelector(`meta[name="${name}"]`).content
mountRecovery(Keycloak, {url: meta('idpass-url'), realm: meta('idpass-realm'), clientId: meta('idpass-app')})
