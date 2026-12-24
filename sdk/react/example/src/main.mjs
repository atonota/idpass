import React from 'react'
import {createRoot} from 'react-dom/client'
import Keycloak from 'keycloak-js'
import * as jose from 'jose'
import {ExampleApp, createExampleLogin} from './app.mjs'

const app = {
  url: IDPASS_URL,
  realm: IDPASS_REALM,
  clientId: IDPASS_CLIENT,
  redirectUri: `${globalThis.location.origin}/`,
}

const login = createExampleLogin({app, Keycloak, jose})
const tracker = {mounts: 0}
globalThis.p315 = tracker
const onProfileMount = () => { tracker.mounts++ }

createRoot(document.getElementById('kok')).render(
  React.createElement(ExampleApp, {React, login, onProfileMount}),
)
