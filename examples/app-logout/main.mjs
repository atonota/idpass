// Browser entry. The app is chosen from this page's own address, not from a query value.
import Keycloak from 'keycloak-js'
import {mountApp} from './app.mjs'

mountApp(Keycloak)
