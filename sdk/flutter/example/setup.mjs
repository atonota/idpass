// sdk/flutter örneğini temiz Flutter projesine kurar ve doğrular.
// Flutter CLI yoksa temiz Flutter şablonuna paketi ve örneği yerleştirir,
// ardından Dart SDK ve yerel HTTPS OIDC sağlayıcısı ile olumlu ve olumsuz akışları sınar.
// Fiziksel Android/iOS telefon ve canlı Keycloak denemesi benzetimle geçer sayılmaz.

// The work is split by responsibility: setup-install.mjs, setup-trial-oidc.mjs,
// setup-dart-runner.mjs and setup-verify.mjs. This file stays the public entry and the command.

import {resolve} from 'node:path'
import {pathToFileURL} from 'node:url'
import {installFlutterExample} from './setup-install.mjs'
import {verifyFlutterExample} from './setup-verify.mjs'

export {installFlutterExample, validateExampleConfig} from './setup-install.mjs'
export {verifyFlutterExample} from './setup-verify.mjs'

function parseCliArgs(argv) {
  const positional = []
  const flags = {}
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--no-verify') {
      flags.verify = false
    } else if (arg === '--no-flutter') {
      flags.flutterBin = false
    } else if (arg === '--issuer' || arg === '--client-id' || arg === '--redirect-url') {
      const next = argv[++i]
      if (!next) throw new Error(`${arg} için değer gerekli.`)
      if (arg === '--issuer') flags.issuer = next
      if (arg === '--client-id') flags.clientId = next
      if (arg === '--redirect-url') flags.redirectUrl = next
    } else if (arg.startsWith('--')) {
      throw new Error(`Bilinmeyen seçenek: ${arg}`)
    } else {
      positional.push(arg)
    }
  }
  if (positional.length !== 1) {
    throw new Error(
      'Kullanım: node sdk/flutter/example/setup.mjs <hedef-klasor> [--issuer <https-url>] [--client-id <id>] [--redirect-url <url>] [--no-verify] [--no-flutter]',
    )
  }
  return {targetDir: positional[0], ...flags}
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const options = parseCliArgs(process.argv.slice(2))
    if (options.verify === false) {
      const installed = installFlutterExample({
        targetDir: options.targetDir,
        issuer: options.issuer ?? 'https://id.idpass.test/realms/trial',
        clientId: options.clientId ?? 'idpass-flutter-trial',
        redirectUrl: options.redirectUrl ?? 'com.atonota.idpass:/oauth2redirect',
        flutterBin: options.flutterBin,
        includeRunCommand: options.issuer != null,
      })
      console.log(JSON.stringify({installed, deviceVerification: {status: 'not_run'}}, null, 2))
    } else {
      const report = await verifyFlutterExample(options)
      console.log(JSON.stringify(report, null, 2))
      if (!report.localVerification.passed) process.exitCode = 1
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Kurulum veya doğrulama başarısız.')
    process.exitCode = 1
  }
}
