import test from 'node:test'
import assert from 'node:assert/strict'
import {probe, guide} from '../sdk/mobile/trial.mjs'

const ios = {
  identifier: 'private-device-id',
  hardwareProperties: {platform: 'iOS', reality: 'physical', marketingName: 'iPhone 16'},
  deviceProperties: {osVersionNumber: '18.6'},
  connectionProperties: {tunnelState: 'connected'},
}

function apple(devices, apps = []) {
  return (cmd, args) => {
    assert.equal(cmd, 'xcrun')
    assert.ok(args.includes('devices') || args.includes('apps'))
    return JSON.stringify({info: {outcome: 'success'}, result: {devices, apps}})
  }
}

function android(props) {
  return (cmd, args) => {
    assert.equal(cmd, 'adb')
    assert.deepEqual(args.slice(0, 2), ['-d', 'shell'])
    return props[args.at(-1)] ?? ''
  }
}

test('IP-P19 P17 require one connected physical phone and the installed app', () => {
  for (const devices of [[], [ios, ios], [{...ios, hardwareProperties: {...ios.hardwareProperties, reality: 'simulator'}}],
    [{...ios, connectionProperties: {tunnelState: 'disconnected'}}]]) {
    assert.throws(() => probe('IP-P19', 'ios', 'dev.sdk.test', apple(devices)))
  }
  assert.throws(() => probe('IP-P19', 'ios', 'dev.sdk.test', apple([ios])))
  const proof = probe('IP-P17', 'ios', 'dev.sdk.test', apple([ios], [{bundleIdentifier: 'dev.sdk.test'}]))
  assert.equal(proof.status, 'not_run')
  assert.equal(proof.model, 'iPhone 16')
  assert.ok(!JSON.stringify(proof).includes('private-device-id'))
})

test('IP-P18 checks a real Android installation and rejects shell fragments', () => {
  const props = {'ro.product.model': 'Pixel 8', 'ro.build.version.release': '15', 'dev.sdk.test': 'package:/data/app/base.apk'}
  assert.throws(() => probe('IP-P18', 'ios', 'dev.sdk.test', apple([ios])))
  assert.throws(() => probe('IP-P18', 'android', 'dev.sdk;ls', android(props)))
  assert.throws(() => probe('IP-P18', 'android', 'dev.sdk.test', android({...props, 'ro.boot.qemu': '1'})))
  assert.throws(() => probe('IP-P18', 'android', 'dev.sdk.test', android({})))
  const proof = probe('IP-P18', 'android', 'dev.sdk.test', android(props))
  assert.equal(proof.os, '15')
  assert.equal(proof.status, 'not_run')
  assert.ok(!JSON.stringify(proof).includes('base.apk'))
})

test('IP-B44 P03 record only fixed observations and never automatically approve a task', async () => {
  const proof = probe('IP-B44', 'ios', undefined, apple([ios]))
  assert.equal((await guide(proof, async () => 'e')).status, 'review_required')
  const refused = await guide(proof, async () => 'secret')
  assert.equal(refused.status, 'not_run')
  assert.ok(!JSON.stringify(refused).includes('secret'))
  const passkey = probe('IP-P03', 'ios', undefined, apple([ios]))
  assert.equal((await guide(passkey, async () => 'h')).status, 'failed')
})
