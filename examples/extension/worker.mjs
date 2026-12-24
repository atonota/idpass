import {Idpass, BrowserExtension} from './idpass/headless.mjs'
import {createAdapter} from './adapter.mjs'
import {authServerUrl, realm, clientId, registered} from './config.mjs'

let extension
let setupError = null
try {
  const adapter = createAdapter({authServerUrl, realm, clientId})
  extension = new BrowserExtension({
    id: chrome.runtime.id,
    redirects: registered,
    launchWebAuthFlow: url => chrome.identity.launchWebAuthFlow({url, interactive: true}),
    resume: callbackUrl => adapter.acceptCallback(callbackUrl),
  })
  new Idpass(adapter, {extension})
} catch (error) {
  setupError = error.message
}

const answer = (message, sender, sendResponse) => {
  if (sender.id === chrome.runtime.id && message?.type === 'setup') { sendResponse({ok: true, value: {setupError, returnTo: extension?.returnTo ?? null}}); return }
  if (!extension) { sendResponse({ok: false, error: setupError}); return }
  extension.handleMessage(message, sender).then(
    value => sendResponse({ok: true, value}),
    error => sendResponse({ok: false, error: error.message}))
  return true
}
chrome.runtime.onMessage.addListener(answer)
chrome.runtime.onMessageExternal.addListener(answer)
