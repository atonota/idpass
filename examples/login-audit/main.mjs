// Browser entry. Keycloak settings come from the page, never from the address bar.
import Keycloak from 'keycloak-js'
import {mountAudit} from './page.mjs'

const setting = name => document.querySelector('meta[name="' + name + '"]').content
const config = {url: setting('idpass-url'), realm: setting('idpass-realm'), clientId: setting('idpass-app')}
// Inside Frappe, frappe.boot exists. Outside Frappe, the page language is used.
const boot = globalThis.frappe?.boot ?? {lang: document.documentElement.lang}
mountAudit(Keycloak, {config, boot})
