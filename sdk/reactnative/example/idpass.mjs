// The sign-in logic of the sdk/reactnative example app. App.js shows its result.
// The app may be closed while the system browser is open. openApp() finishes that sign-in
// when the phone opens the app again with the return address.
import {ReactNativeLogin, reactNativeLinking} from '@atonota/idpass/sdk/reactnative/login'

// store keeps the started sign-in while the app is closed. Use a secure store, for example react-native-keychain.
// timeoutMs is how long the open app waits for the browser to return.
export function createLogin({config, Linking, store, verify, fetch, crypto, now, timeoutMs} = {}) {
  if (!store) throw new TypeError('Kapalı uygulamadan dönüş için kayıt yeri gerekir')
  return new ReactNativeLogin({issuer: config?.issuer, clientId: config?.clientId, redirectUri: config?.redirectUri,
    verify, store, fetch, crypto, now, authorize: reactNativeLinking({Linking, timeoutMs})})
}

// Runs when the app starts. Linking.getInitialURL() gives the address that opened the app, or null.
export function openApp({login, Linking}) {
  return result(async () => login.resume(await Linking.getInitialURL()))
}

export function startSignIn(login) {
  return result(() => login.signIn())
}

async function result(run) {
  try {
    const account = await run()
    return account ? {status: 'signed-in', account} : {status: 'signed-out'}
  } catch (error) {
    return {status: 'error', message: error instanceof Error ? error.message : 'Giriş tamamlanamadı'}
  }
}
