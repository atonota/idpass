import {performance} from 'node:perf_hooks'
import {ReadyServers} from './servers.mjs'
import {TrialBrowser, localClient} from './failover.mjs'
import {UpgradeNode, imageVersion} from './upgrade-node.mjs'
import {HeadlessUpgradeClient} from './upgrade-client.mjs'
import {CompatibilityProbe} from './upgrade-probe.mjs'

const activeClusters = new WeakSet()

// ID-P333: approved recovery limits. Without limits the rollback is only measured.
export function recoveryLimits(limits) {
  if (limits === undefined) return undefined
  if (!limits || typeof limits !== 'object' || Array.isArray(limits)) throw new TypeError('Geçersiz kurtarma sınırı')
  const {maxMs, maxFailedLogins = 0} = limits
  if (!Number.isSafeInteger(maxMs) || maxMs < 1) throw new TypeError('Geçersiz kurtarma süresi sınırı')
  if (!Number.isSafeInteger(maxFailedLogins) || maxFailedLogins < 0) throw new TypeError('Geçersiz başarısız giriş sınırı')
  return Object.freeze({maxMs, maxFailedLogins})
}

// ID-P333: background sign-in load during a rollback. Each worker signs in again and again.
// A sign-in fails when it does not open a session for the expected Keycloak user.
class SignInLoad {
  #workers
  #signIn
  #subject
  #running = false
  #loops = []
  #inFlight = new Set()
  #attempted = 0
  #failed = 0
  #identityMismatches = 0

  constructor(workers, signIn, subject) {
    this.#workers = workers
    this.#signIn = signIn
    this.#subject = subject
  }

  start() {
    this.#running = true
    for (let i = 0; i < this.#workers; i++) this.#loops.push(this.#loop())
  }

  async #loop() {
    while (this.#running) {
      const attempt = Promise.resolve().then(this.#signIn).then(
        check => {
          if (!check?.ok) return false
          if (check.subject === this.#subject()) return true
          this.#identityMismatches++
          return false
        },
        () => false,
      )
      this.#inFlight.add(attempt)
      const ok = await attempt
      this.#inFlight.delete(attempt)
      this.#attempted++
      if (!ok) this.#failed++
      await new Promise(resolve => setImmediate(resolve))
    }
  }

  // Waits for the sign-ins that are running now. New ones go only to nodes that are not drained.
  async settle() {
    await Promise.allSettled([...this.#inFlight])
  }

  async stop() {
    this.#running = false
    await Promise.allSettled(this.#loops)
  }

  summary() {
    return Object.freeze({
      workers: this.#workers, attempted: this.#attempted, failed: this.#failed,
      identityMismatches: this.#identityMismatches,
    })
  }
}

// Coordinates a rolling upgrade one node at a time, probing the first upgraded node before
// admitting traffic or touching the other node.
export class RollingUpgradeTrial {
  #cluster
  #servers
  #probe
  #headless
  #browser
  #onPhase
  #now

  constructor(cluster, {
    origin,
    client = localClient(),
    servers,
    probe,
    browser,
    fetch = globalThis.fetch,
    timeout = 2000,
    registration = true,
    authorizeApp,
    onPhase,
    now = () => performance.now(),
  } = {}) {
    if (!cluster || !Array.isArray(cluster.nodes) || cluster.nodes.length < 2 ||
        cluster.nodes.some(node => !(node instanceof UpgradeNode)) ||
        typeof cluster.stop !== 'function' || typeof cluster.upgrade !== 'function') {
      throw new TypeError('Geçiş denemesi için en az iki sunucu gerekir')
    }
    if (new Set(cluster.nodes.map(node => node.name)).size !== cluster.nodes.length ||
        new Set(cluster.nodes.map(node => node.url)).size !== cluster.nodes.length) {
      throw new TypeError('Sunucu adları ve adresleri ayrı olmalıdır')
    }
    if (onPhase !== undefined && typeof onPhase !== 'function') {
      throw new TypeError('Geçersiz aşama denetimi')
    }
    const publicOrigin = origin ?? cluster.origin
    if (!publicOrigin) throw new TypeError('Genel sunucu adresi gerekli')

    this.#cluster = cluster
    this.#servers = servers ?? new ReadyServers(cluster.nodes, {fetch, timeout})
    this.#browser = browser ?? (() => new TrialBrowser({
      origin: publicOrigin,
      realm: client.realm,
      clientId: client.clientId,
      redirectUri: client.redirectUri,
      fetch,
    }))
    this.#probe = probe ?? new CompatibilityProbe({
      origin: publicOrigin,
      realm: client.realm,
      clientId: client.clientId,
      redirectUri: client.redirectUri,
      fetch,
      timeout,
      browser: this.#browser,
    })
    this.#headless = new HeadlessUpgradeClient({
      origin: publicOrigin,
      realm: client.realm,
      clientId: client.clientId,
      redirectUri: client.redirectUri,
      servers: this.#servers,
      nodes: cluster.nodes,
      fetch,
      registration,
      authorizeApp,
    })
    this.#onPhase = onPhase
    this.#now = now
  }

  get servers() { return this.#servers }

  async run(credentials, {target, expectedVersion} = {}) {
    const fail = (reason, extra = {}) => Object.freeze({ok: false, reason, ...extra})
    if (typeof target !== 'string' || !target.trim()) throw new TypeError('Hedef sürüm gerekli')
    if (activeClusters.has(this.#cluster)) return fail('upgrade-busy')

    activeClusters.add(this.#cluster)
    try {
      const initialNodes = [...this.#cluster.nodes]
      const [first, ...rest] = initialNodes
      const second = rest[0]
      const fromVersion = first.version

      for (const node of initialNodes) this.#servers.release(node.name)
      const readyAtStart = await this.#servers.ready()
      if (readyAtStart.length !== initialNodes.length) {
        return fail('cluster-not-ready')
      }

      // Open a baseline session on the untouched second node to record the persistent user id
      // and check mixed-version session compatibility once the first node upgrades.
      const preUpgradeSession = this.#browser()
      const baseline = await preUpgradeSession.signIn(second, credentials)
      if (baseline.status !== 'page' || typeof baseline.subject !== 'string' || !baseline.subject) {
        return fail('baseline-sign-in', {node: second.name})
      }
      const expectedSubject = baseline.subject

      let attempted = 0
      let succeeded = 0
      const phases = []
      const verifyNewLogin = async (phase, theme = attempted % 2 === 0 ? 'light' : 'dark') => {
        attempted++
        const check = await this.#headless.signIn(credentials, {theme})
        const ok = check.ok && check.subject === expectedSubject
        if (ok) succeeded++
        phases.push(Object.freeze({phase, ok, node: check.node}))
        if (this.#onPhase) await this.#onPhase(Object.freeze({phase, node: check.node, ok}))
        return ok
      }
      const loginSummary = () => Object.freeze({
        attempted,
        succeeded,
        interrupted: attempted !== succeeded,
        phases: Object.freeze([...phases]),
      })

      if (!( await verifyNewLogin('before-upgrade'))) {
        return fail('baseline-sign-in', {newLogins: loginSummary()})
      }

      // 1. Update ONLY the first node first, keeping it drained out of live traffic until probed.
      this.#servers.drain(first.name)
      let upgradedFirst
      try {
        await this.#cluster.stop(first.name)
        await verifyNewLogin('during-first-stop')
        upgradedFirst = await this.#cluster.upgrade(first.name, target)
      } catch {
        await verifyNewLogin('after-first-upgrade-error')
        return Object.freeze({
          ok: false,
          reason: 'upgrade-failed',
          failedNode: first.name,
          fromVersion,
          upgraded: Object.freeze([first.name]),
          untouched: Object.freeze(rest.map(node => node.name)),
          secondUpgraded: false,
          newLogins: loginSummary(),
          nodes: Object.freeze([
            Object.freeze({name: first.name, version: first.version, upgraded: false, compatible: false, serving: false}),
            ...rest.map(node => Object.freeze({
              name: node.name,
              version: node.version,
              upgraded: false,
              compatible: true,
              serving: true,
            })),
          ]),
        })
      }
      if (!(upgradedFirst instanceof UpgradeNode)) {
        await verifyNewLogin('after-first-upgrade-error')
        return fail('upgrade-failed', {
          failedNode: first.name,
          untouched: Object.freeze(rest.map(node => node.name)),
          secondUpgraded: false,
          newLogins: loginSummary(),
        })
      }
      this.#headless.updateNodes([upgradedFirst, ...rest])

      // Even if the upgraded first node already answers UP on /health/ready, live logins stay on the second node.
      await verifyNewLogin('before-first-probe')

      // 2. Measure the first upgraded node's suitability with a trial request.
      const firstProbe = await this.#probe.measure(upgradedFirst, credentials, {
        expectedVersion,
        expectedSubject,
        existingSession: preUpgradeSession,
      })

      if (!firstProbe.ok) {
        // ID-129-B: incompatible first instance. Keep it quarantined and NEVER upgrade the other server.
        await verifyNewLogin('after-first-rejected')
        return Object.freeze({
          ok: false,
          reason: firstProbe.reason,
          failedNode: first.name,
          probe: firstProbe,
          fromVersion,
          toVersion: upgradedFirst.version,
          upgraded: Object.freeze([first.name]),
          untouched: Object.freeze(rest.map(node => node.name)),
          secondUpgraded: false,
          newLogins: loginSummary(),
          nodes: Object.freeze([
            Object.freeze({
              name: first.name,
              version: upgradedFirst.version,
              upgraded: true,
              compatible: false,
              serving: false,
            }),
            ...rest.map(node => Object.freeze({
              name: node.name,
              version: node.version,
              upgraded: false,
              compatible: true,
              serving: true,
            })),
          ]),
        })
      }

      // 3. First node passed compatibility probe. Admit it to ReadyServers, then upgrade remaining nodes one by one.
      this.#servers.release(first.name)

      const upgradedNodes = [upgradedFirst]
      for (let i = 0; i < rest.length; i++) {
        const current = rest[i]
        const peerSession = this.#browser()
        const peerSigned = await peerSession.signIn(upgradedFirst, credentials)
        if (peerSigned.status !== 'page' || peerSigned.subject !== expectedSubject) {
          return fail('peer-session-failed', {failedNode: upgradedFirst.name, newLogins: loginSummary()})
        }

        this.#servers.drain(current.name)
        await this.#cluster.stop(current.name)
        await verifyNewLogin(`during-node-${i + 2}-stop`)

        const upgradedCurrent = await this.#cluster.upgrade(current.name, target)
        if (!(upgradedCurrent instanceof UpgradeNode)) {
          return fail('upgrade-failed', {failedNode: current.name, newLogins: loginSummary()})
        }
        upgradedNodes.push(upgradedCurrent)
        this.#headless.updateNodes([...upgradedNodes, ...rest.slice(i + 1)])

        await verifyNewLogin(`before-node-${i + 2}-probe`)

        const currentProbe = await this.#probe.measure(upgradedCurrent, credentials, {
          expectedVersion,
          expectedSubject,
          existingSession: peerSession,
        })
        const preUpgradeStillValid = currentProbe.ok
          ? await preUpgradeSession.openProtected(upgradedCurrent).then(
              res => res.status === 'page' && res.subject === expectedSubject,
              () => false,
            )
          : true
        const effectiveProbe = currentProbe.ok && !preUpgradeStillValid
          ? Object.freeze({ok: false, node: upgradedCurrent.name, version: upgradedCurrent.version, reason: 'session-incompatible'})
          : currentProbe
        if (!effectiveProbe.ok) {
          await verifyNewLogin(`after-node-${i + 2}-rejected`)
          return Object.freeze({
            ok: false,
            reason: effectiveProbe.reason,
            failedNode: current.name,
            probe: effectiveProbe,
            fromVersion,
            toVersion: upgradedCurrent.version,
            upgraded: Object.freeze(upgradedNodes.map(node => node.name)),
            untouched: Object.freeze(rest.slice(i + 1).map(node => node.name)),
            secondUpgraded: true,
            newLogins: loginSummary(),
            nodes: Object.freeze([
              ...upgradedNodes.slice(0, -1).map(node => Object.freeze({
                name: node.name,
                version: node.version,
                upgraded: true,
                compatible: true,
                serving: true,
              })),
              Object.freeze({
                name: upgradedCurrent.name,
                version: upgradedCurrent.version,
                upgraded: true,
                compatible: false,
                serving: false,
              }),
              ...rest.slice(i + 1).map(node => Object.freeze({
                name: node.name,
                version: node.version,
                upgraded: false,
                compatible: true,
                serving: true,
              })),
            ]),
          })
        }

        this.#servers.release(current.name)
      }

      // Verify post-upgrade round-robin logins across all upgraded nodes.
      for (let step = 0; step < upgradedNodes.length; step++) {
        await verifyNewLogin(`after-upgrade-${step + 1}`)
      }

      const summary = loginSummary()
      if (summary.interrupted) {
        return fail('login-interrupted', {
          fromVersion,
          toVersion: upgradedNodes.at(-1).version,
          upgraded: Object.freeze(upgradedNodes.map(node => node.name)),
          untouched: Object.freeze([]),
          secondUpgraded: true,
          newLogins: summary,
        })
      }

      return Object.freeze({
        ok: true,
        fromVersion,
        toVersion: upgradedNodes.at(-1).version,
        upgraded: Object.freeze(upgradedNodes.map(node => node.name)),
        untouched: Object.freeze([]),
        secondUpgraded: true,
        newLogins: summary,
        nodes: Object.freeze(upgradedNodes.map(node => Object.freeze({
          name: node.name,
          version: node.version,
          upgraded: true,
          compatible: true,
          serving: true,
        }))),
      })
    } finally {
      activeClusters.delete(this.#cluster)
    }
  }

  // ID-P248: returns every node not on the previous image back to it, one node at a time.
  // Each restored node stays drained until a trial sign-in returns the same Keycloak identity.
  // A lost or changed account is data loss: the rollback stops and release approval is refused.
  // ID-P333: `load` workers keep signing in while the rollback runs. `limits` holds the approved
  // rollback time `maxMs` and the approved number of failed sign-ins `maxFailedLogins`.
  // The time runs from the first drained node to the last check. A limit that is exceeded refuses approval.
  async rollback(credentials, {previous, load = 0, limits} = {}) {
    if (typeof previous !== 'string' || !previous.trim()) throw new TypeError('Önceki sürüm gerekli')
    const toVersion = imageVersion(previous)
    if (!Number.isInteger(load) || load < 0 || load > 16) throw new TypeError('Geçersiz yük')
    const approved = recoveryLimits(limits)
    let started
    let expectedSubject
    let identityChanged = false
    const elapsed = () => started === undefined ? undefined : Math.max(0, this.#now() - started)
    const recovery = ms => ms === undefined ? {} : {
      durationMs: Math.ceil(ms), ...(approved ? {limits: approved} : {}),
    }
    const traffic = new SignInLoad(load, () => this.#headless.signIn(credentials), () => expectedSubject)
    const wrongIdentity = () => identityChanged || traffic.summary().identityMismatches > 0
    const fail = async (reason, extra = {}, measuredMs) => {
      await traffic.stop()
      const mismatch = wrongIdentity() ? {dataLoss: true, reason: 'data-loss'} : {}
      return Object.freeze({
        ok: false, reason, releaseApproved: false, ...extra, ...recovery(measuredMs ?? elapsed()),
        load: traffic.summary(), ...mismatch,
      })
    }
    if (activeClusters.has(this.#cluster)) return fail('upgrade-busy')

    activeClusters.add(this.#cluster)
    try {
      const targets = this.#cluster.nodes.filter(node => node.version !== toVersion)
      if (targets.length === 0) return fail('nothing-to-rollback', {toVersion})

      let attempted = 0
      let succeeded = 0
      const phases = []
      const verifyNewLogin = async phase => {
        attempted++
        const check = await this.#headless.signIn(credentials, {theme: attempted % 2 === 0 ? 'dark' : 'light'})
        expectedSubject ??= check.ok ? check.subject : undefined
        if (check.ok && check.subject !== expectedSubject) identityChanged = true
        const ok = check.ok && check.subject === expectedSubject
        if (ok) succeeded++
        phases.push(Object.freeze({phase, ok, node: check.node}))
        if (this.#onPhase) await this.#onPhase(Object.freeze({phase, node: check.node, ok}))
        return ok
      }
      const loginSummary = () => Object.freeze({
        attempted,
        succeeded,
        interrupted: attempted !== succeeded,
        phases: Object.freeze([...phases]),
      })

      if (!(await verifyNewLogin('before-rollback'))) {
        return fail('baseline-sign-in', {newLogins: loginSummary()})
      }

      const rolledBack = []
      started = this.#now()
      traffic.start()
      for (let i = 0; i < targets.length; i++) {
        const current = targets[i]
        const untouched = () => Object.freeze(targets.slice(i + 1).map(node => node.name))
        const failIdentity = () => fail('data-loss', {
          failedNode: current.name, toVersion, rolledBack: Object.freeze([...rolledBack]),
          untouched: untouched(), newLogins: loginSummary(),
        })
        this.#servers.drain(current.name)
        // Sign-ins that already reached the drained node finish before it stops.
        await traffic.settle()
        if (wrongIdentity()) return failIdentity()
        let restored
        try {
          await this.#cluster.stop(current.name)
          if (wrongIdentity()) return failIdentity()
          await verifyNewLogin(`during-rollback-${i + 1}-stop`)
          if (wrongIdentity()) return failIdentity()
          restored = await this.#cluster.upgrade(current.name, previous)
        } catch {}
        if (!(restored instanceof UpgradeNode)) {
          return fail('rollback-failed', {failedNode: current.name, untouched: untouched(), newLogins: loginSummary()})
        }
        this.#headless.updateNodes(this.#cluster.nodes)
        if (wrongIdentity()) return failIdentity()
        await verifyNewLogin(`before-rollback-${i + 1}-probe`)
        if (wrongIdentity()) return failIdentity()

        const probe = await this.#probe.measure(restored, credentials, {expectedVersion: toVersion, expectedSubject})
        if (!probe.ok) {
          const dataLoss = probe.reason === 'login-incompatible'
          return fail(dataLoss ? 'data-loss' : probe.reason, {
            dataLoss,
            failedNode: current.name,
            probe,
            toVersion,
            rolledBack: Object.freeze([...rolledBack]),
            untouched: untouched(),
            newLogins: loginSummary(),
          })
        }
        if (wrongIdentity()) return failIdentity()
        this.#servers.release(current.name)
        rolledBack.push(Object.freeze({name: current.name, from: current.version, to: restored.version}))
      }

      for (let step = 0; step < this.#cluster.nodes.length; step++) {
        await verifyNewLogin(`after-rollback-${step + 1}`)
        if (wrongIdentity()) break
      }
      await traffic.stop()
      const measuredMs = elapsed()
      const newLogins = loginSummary()
      if (wrongIdentity()) {
        return fail('data-loss', {toVersion, rolledBack: Object.freeze(rolledBack), newLogins}, measuredMs)
      }
      if (newLogins.interrupted) {
        return fail('login-interrupted', {dataLoss: false, toVersion, rolledBack: Object.freeze(rolledBack), newLogins}, measuredMs)
      }
      const loadResult = traffic.summary()
      const exceeded = []
      if (approved && measuredMs > approved.maxMs) exceeded.push('durationMs')
      if (approved && loadResult.failed > approved.maxFailedLogins) exceeded.push('failedLogins')
      const limitResult = approved ? {withinLimits: exceeded.length === 0, exceeded: Object.freeze(exceeded)} : {}
      if (exceeded.length) {
        return fail('recovery-limit-exceeded', {dataLoss: false, toVersion, rolledBack: Object.freeze(rolledBack), newLogins, ...limitResult}, measuredMs)
      }
      return Object.freeze({
        ok: true,
        // A plain compatibility rollback remains valid. A load run without a target is measurement only.
        releaseApproved: load === 0 || approved !== undefined,
        dataLoss: false,
        toVersion,
        rolledBack: Object.freeze(rolledBack),
        newLogins,
        ...recovery(measuredMs),
        ...limitResult,
        load: loadResult,
      })
    } finally {
      await traffic.stop()
      activeClusters.delete(this.#cluster)
    }
  }
}
