// Verifies the installed example with the Dart SDK and the local HTTPS OIDC provider.
// Used by setup.mjs.

import {spawn, spawnSync} from 'node:child_process'
import {existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {DART_VERIFY_RUNNER} from './setup-dart-runner.mjs'
import {installFlutterExample, resolveDartBin} from './setup-install.mjs'
import {generateTlsCertificates, startTrialOidcServer} from './setup-trial-oidc.mjs'

function runDartAsync(bin, args, options) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(bin, args, {...options, stdio: ['ignore', 'pipe', 'pipe']})
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      rejectPromise(new Error('Dart doğrulama süreci zaman aşımına uğradı.'))
    }, options.timeout ?? 30_000)
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', chunk => {
      stdout += chunk
    })
    child.stderr.on('data', chunk => {
      stderr += chunk
    })
    child.on('error', err => {
      clearTimeout(timer)
      rejectPromise(err)
    })
    child.on('close', status => {
      clearTimeout(timer)
      resolvePromise({status, stdout, stderr})
    })
  })
}

export async function verifyFlutterExample({
  targetDir,
  issuer,
  clientId = 'idpass-flutter-trial',
  redirectUrl = 'com.atonota.idpass:/oauth2redirect',
  flutterBin,
  dartBin,
} = {}) {
  const trialTemp = mkdtempSync(join(tmpdir(), 'idpass-p312-trial-'))
  const dartHome = join(trialTemp, 'dart-home')
  mkdirSync(dartHome, {recursive: true})

  let oidcServer
  let runnerFile
  try {
    const dart = resolveDartBin(dartBin, dartHome)
    const certs = generateTlsCertificates(trialTemp)
    oidcServer = await startTrialOidcServer({
      cert: certs.cert,
      key: certs.key,
      clientId,
      redirectUrl,
    })

    const effectiveIssuer = issuer ?? oidcServer.issuer
    const cleanProject = installFlutterExample({
      targetDir,
      issuer: effectiveIssuer,
      includeRunCommand: issuer != null,
      clientId,
      redirectUrl,
      flutterBin,
    })

    // 1. Temiz projede sözdizimi ve statik çözümleme denetimi yap.
    const syntax = spawnSync(dart.bin, ['format', '--output=none', 'lib', 'test'], {
      cwd: cleanProject.appDir,
      encoding: 'utf8',
      env: {...process.env, HOME: dartHome},
      timeout: 60_000,
    })
    if (syntax.status !== 0) {
      throw new Error(`Dart sözdizimi denetimi başarısız:\n${syntax.stderr || syntax.stdout}`)
    }
    const analyze = spawnSync(
      dart.bin,
      ['analyze', join('lib', 'example_app.dart'), join('..', 'packages', 'idpass_flutter', 'lib', 'login.dart')],
      {
        cwd: cleanProject.appDir,
        encoding: 'utf8',
        env: {...process.env, HOME: dartHome},
        timeout: 120_000,
      },
    )
    if (analyze.status !== 0) {
      throw new Error(`Dart çözümlemesi başarısız:\n${analyze.stderr || analyze.stdout}`)
    }

    // 2. Temiz projenin paket haritası üzerinden olumlu ve olumsuz HTTPS OIDC akışlarını çalıştır.
    runnerFile = join(cleanProject.appDir, '.dart_tool', 'idpass_verify_runner.dart')
    writeFileSync(runnerFile, DART_VERIFY_RUNNER)
    const packageConfig = join(cleanProject.appDir, '.dart_tool', 'package_config.json')
    const run = await runDartAsync(
      dart.bin,
      [`--packages=${packageConfig}`, runnerFile, oidcServer.issuer, clientId, redirectUrl, certs.caPemPath],
      {
        cwd: cleanProject.appDir,
        env: {...process.env, HOME: dartHome},
        timeout: 30_000,
      },
    )
    if (run.status !== 0) {
      throw new Error(`Temiz proje doğrulaması başarısız:\n${run.stderr || run.stdout}`)
    }

    const lines = run.stdout.trim().split('\n')
    const parsed = JSON.parse(lines.at(-1))
    const steps = [
      {
        name: 'clean_install_and_analyze',
        expected: 'Dağıtılan paket ve örnek temiz projeye kurulur, Dart çözümlemesinden hatasız geçer.',
        observed: {
          mode: cleanProject.mode,
          analyzeExitCode: analyze.status,
        },
        passed: analyze.status === 0,
      },
      ...parsed.steps,
    ]
    const allPassed = steps.every(step => step.passed === true)

    return {
      sdkVersion: cleanProject.sdkVersion,
      environment: {
        platform: `${process.platform}-${process.arch}`,
        nodeVersion: process.version,
        dartVersion: dart.version,
        flutterAvailable: cleanProject.flutterAvailable,
        installMode: cleanProject.mode,
      },
      cleanProject,
      localVerification: {
        passed: allPassed,
        steps,
      },
      deviceVerification: {
        status: 'not_run',
        ios: 'not_run',
        android: 'not_run',
        note:
          'Fiziksel iOS/Android telefonlar ve canlı Keycloak üzerinde AppAuth denemesi bu ortamda çalıştırılmadı; benzetim gerçek cihaz kabulü sayılmaz.',
      },
    }
  } finally {
    if (runnerFile && existsSync(runnerFile)) {
      rmSync(runnerFile, {force: true})
    }
    if (oidcServer) {
      await oidcServer.close()
    }
    rmSync(trialTemp, {recursive: true, force: true})
  }
}
