// Build a per-host trial kit. Never edit a deployed association file or a signed app.
import {mkdirSync, readFileSync, writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {pathToFileURL} from 'node:url'

const json = value => JSON.stringify(value, null, 2) + '\n'
const allowed = ['callback', 'appleId', 'androidId', 'certificate']
export function links(profile) {
  if (!profile || Object.entries(profile).some(([key, value]) => !allowed.includes(key) || typeof value !== 'string')) {
    throw new Error('Yalnız uygulama bağlantısı ve imza bilgileri kabul edilir.')
  }
  const {callback, appleId, androidId, certificate} = profile
  if (!/^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?:\/[a-zA-Z0-9_-]+)+$/.test(callback)) {
    throw new Error('Uygulamanın tam HTTPS dönüş adresini girin.')
  }
  const {hostname, pathname} = new URL(callback)
  const files = {}
  if (appleId !== undefined) {
    if (!/^[A-Z0-9]{10}\.[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/.test(appleId)) {
      throw new Error('Apple uygulama kimliğini denetleyin.')
    }
    files['.well-known/apple-app-site-association'] = json({
      applinks: {details: [{appIDs: [appleId], components: [{'/': pathname}]}]},
    })
    files['App.entitlements'] = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.developer.associated-domains</key>
  <array><string>applinks:${hostname}</string></array>
</dict></plist>
`
  }
  if (androidId !== undefined || certificate !== undefined) {
    if (!/^[a-zA-Z]\w*(?:\.[a-zA-Z]\w*)+$/.test(androidId) || !/^(?:[\da-f]{2}:){31}[\da-f]{2}$/i.test(certificate)) {
      throw new Error('Android paket adını ve imza sertifikasının SHA-256 izini denetleyin.')
    }
    files['.well-known/assetlinks.json'] = json([{
      relation: ['delegate_permission/common.handle_all_urls'],
      target: {namespace: 'android_app', package_name: androidId, sha256_cert_fingerprints: [certificate.toUpperCase()]},
    }])
    files['AndroidManifest.xml'] = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:tools="http://schemas.android.com/tools">
  <application>
    <activity android:name="net.openid.appauth.RedirectUriReceiverActivity"
        android:exported="true" tools:node="replace">
      <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="${hostname}" android:path="${pathname}"/>
      </intent-filter>
    </activity>
  </application>
</manifest>
`
  }
  if (!Object.keys(files).length) throw new Error('En az bir uygulama belirtin.')
  return files
}

export function writeLinks(profile, dest) {
  const files = links(profile)
  mkdirSync(dest, {mode: 0o700})
  mkdirSync(join(dest, '.well-known'))
  for (const [file, data] of Object.entries(files)) writeFileSync(join(dest, file), data, {flag: 'wx'})
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [, , config, dest] = process.argv
    if (!config || !dest) throw new Error()
    writeLinks(JSON.parse(readFileSync(config, 'utf8')), dest)
    console.log('Dosyalar hazır. Sunucu ve uygulama ayarları değişmedi.')
  } catch {
    console.error('Dosyalar hazırlanamadı. Profil bilgilerini denetleyin. Yeni bir klasör adı seçin.')
    process.exitCode = 1
  }
}
