import * as Vue from 'vue'
import Keycloak from 'keycloak-js'
import * as jose from 'jose'
import {createExampleApp} from './app.mjs'

const app = {
  url: IDPASS_URL,
  realm: IDPASS_REALM,
  clientId: IDPASS_CLIENT,
  redirectUri: `${location.origin}/`,
}
const example = createExampleApp({Vue, Keycloak, jose, app})
window.p316 = example.metrics
example.app.mount('#kok')
