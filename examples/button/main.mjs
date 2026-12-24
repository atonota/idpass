// Browser entry. The app number comes from the page, never from the address bar.
import Keycloak from 'keycloak-js'
import {mountPage} from './page.mjs'

const clientId = document.querySelector('meta[name="idpass-app"]').content
mountPage(Keycloak, {clientId})
