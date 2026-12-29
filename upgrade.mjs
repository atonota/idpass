import {KEYCLOAK_IMAGE} from './cluster.mjs'
import {DockerRuntime} from './trial-runtime.mjs'
import {LocalUpgradeCluster} from './upgrade-cluster.mjs'
import {RollingUpgradeTrial, recoveryLimits} from './upgrade-trial.mjs'
import {pathToFileURL} from 'node:url'
export {DockerRuntime}
export {UpgradeNode, imageVersion} from './upgrade-node.mjs'
export {HeadlessUpgradeClient} from './upgrade-client.mjs'
export {CompatibilityProbe} from './upgrade-probe.mjs'
export {LocalUpgradeCluster, RollingUpgradeTrial}

// Verifies zero-downtime rolling version upgrades across a two-node Keycloak cluster.
// One node is drained and upgraded first, then measured with a trial request before it receives
// live logins or before the second node is touched. Passwords go only to Keycloak's form,
// and results never carry passwords, authorization codes, cookies, tokens or user numbers.
// The code is split by responsibility: upgrade-node.mjs (shared rules), upgrade-client.mjs (OIDC sign-in),
// upgrade-probe.mjs (compatibility probe), upgrade-trial.mjs (rolling trial and rollback) and
// upgrade-cluster.mjs (local Docker cluster). This file stays the single public entry and command.

// node upgrade.mjs [fromImage] [targetImage] [space] [--rollback]: runs an isolated local rolling upgrade trial.
// With --rollback the trial then returns every node to fromImage and checks that sign-in works again.
// ID-P333: --load=N keeps N sign-in workers busy during the rollback. --max-ms=N is the approved
// rollback time and --max-failed=N the approved number of failed sign-ins.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2).filter(arg => !arg.startsWith('--'))
  const withRollback = process.argv.includes('--rollback')
  const option = name => {
    const flags = process.argv.filter(arg => arg === `--${name}` || arg.startsWith(`--${name}=`))
    if (!flags.length) return undefined
    const value = flags[0].slice(name.length + 3)
    if (!withRollback || flags.length !== 1 || !/^\d+$/.test(value)) throw new TypeError(`Geçersiz --${name} seçeneği`)
    return Number(value)
  }
  const load = option('load') ?? 0
  const maxMs = option('max-ms')
  const maxFailedLogins = option('max-failed')
  if (maxFailedLogins !== undefined && maxMs === undefined) throw new TypeError('--max-failed için --max-ms gerekli')
  if (!Number.isSafeInteger(load) || load > 16) throw new TypeError('Geçersiz yük')
  const limits = maxMs === undefined ? undefined : recoveryLimits({maxMs, maxFailedLogins})
  const fromImage = args[0] ?? `idpass-keycloak:${KEYCLOAK_IMAGE.split(':')[1]}`
  const targetImage = args[1] ?? fromImage
  const space = args[2] ?? 'id-129'
  const cluster = new LocalUpgradeCluster(new DockerRuntime(), {space, image: fromImage})
  try {
    await cluster.start()
    const credentials = await cluster.createUser()
    const trial = new RollingUpgradeTrial(cluster)
    const result = await trial.run(credentials, {target: targetImage})
    console.log(JSON.stringify(result))
    process.exitCode = result.ok ? 0 : 1
    if (withRollback) {
      const rollback = await trial.rollback(credentials, {previous: fromImage, load, limits})
      console.log(JSON.stringify(rollback))
      process.exitCode = result.ok && rollback.ok && rollback.releaseApproved ? 0 : 1
    }
  } finally {
    await cluster.remove()
  }
}
