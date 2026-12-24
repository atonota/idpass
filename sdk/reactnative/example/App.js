import {install} from 'react-native-quick-crypto'
import React, {useEffect, useMemo, useState} from 'react'
import {Linking, Pressable, StyleSheet, Text, View} from 'react-native'
import * as Keychain from 'react-native-keychain'
import {createRemoteJWKSet, jwtVerify} from 'jose'
import {createLogin, openApp, startSignIn} from './idpass.mjs'

// React Native has no WebCrypto. react-native-quick-crypto adds it as globalThis.crypto.
install()

// Trial values. Use your own trial realm and app. The redirect address must match the Keycloak client.
const config = {
  issuer: 'https://id.example.test/realms/demo',
  clientId: 'idpass-reactnative',
  redirectUri: 'com.example.idpass:/callback',
}

// The started sign-in holds a one-time secret. The keychain keeps it on this device only.
const store = {
  async getItem(key) {
    const item = await Keychain.getGenericPassword({service: key})
    return item ? item.password : null
  },
  async setItem(key, value) {
    await Keychain.setGenericPassword('idpass', value,
      {service: key, accessible: Keychain.ACCESSIBLE.WHEN_UNLOCKED_THIS_DEVICE_ONLY})
  },
  async removeItem(key) {
    await Keychain.resetGenericPassword({service: key})
  },
}

const keys = createRemoteJWKSet(new URL(`${config.issuer}/protocol/openid-connect/certs`))
const verify = (token, options) => jwtVerify(token, keys, options)

const tokens = {
  space: 24,
  text: 16,
  title: 20,
  ink: '#1d2330',
  muted: '#4a5263',
  surface: '#f4f1ea',
  action: '#1f4f8a',
  actionText: '#ffffff',
  danger: '#9b2c2c',
  radius: 10,
  target: 48,
}

export default function App() {
  const login = useMemo(() => createLogin({config, Linking, store, verify}), [])
  const [state, setState] = useState({status: 'loading'})

  // The phone may have closed the app during the sign-in. The return address finishes it here.
  useEffect(() => { openApp({login, Linking}).then(setState) }, [login])

  const signIn = async () => {
    setState({status: 'loading'})
    setState(await startSignIn(login))
  }

  return (
    <View style={styles.page}>
      {state.status === 'loading' && <Text style={styles.text}>Giriş denetleniyor.</Text>}
      {state.status === 'signed-in' && (
        <Text style={styles.title}>Giriş yapıldı: {state.account.username ?? state.account.subject}</Text>
      )}
      {state.status === 'error' && <Text style={[styles.text, styles.error]}>{state.message}</Text>}
      {(state.status === 'signed-out' || state.status === 'error') && (
        <Pressable accessibilityRole="button" onPress={signIn} style={styles.button}>
          <Text style={styles.buttonText}>Giriş yap</Text>
        </Pressable>
      )}
    </View>
  )
}

const styles = StyleSheet.create({
  page: {flex: 1, justifyContent: 'center', padding: tokens.space, gap: tokens.space, backgroundColor: tokens.surface},
  title: {fontSize: tokens.title, color: tokens.ink},
  text: {fontSize: tokens.text, color: tokens.muted},
  error: {color: tokens.danger},
  button: {minHeight: tokens.target, justifyContent: 'center', alignItems: 'center',
    borderRadius: tokens.radius, backgroundColor: tokens.action},
  buttonText: {fontSize: tokens.text, color: tokens.actionText},
})
