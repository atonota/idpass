import assert from 'node:assert/strict'
import test from 'node:test'
import {crc32, deflateSync} from 'node:zlib'
import {AppLogos} from '../cloud/logo.mjs'

const SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])

function chunk(type, data = Buffer.alloc(0)) {
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data])
  const out = Buffer.alloc(12 + data.length)
  out.writeUInt32BE(data.length, 0)
  body.copy(out, 4)
  out.writeUInt32BE(crc32(body), 8 + data.length)
  return out
}

// A real RGBA PNG. Every pixel has the given grey value.
function png({width = 2, height = 2, grey = 0x7f, extra = [], parts, interlace = 0} = {}) {
  const ihdr = Buffer.alloc(13)
  ihdr.writeUInt32BE(width, 0)
  ihdr.writeUInt32BE(height, 4)
  ihdr[8] = 8
  ihdr[9] = 6
  ihdr[12] = interlace
  const row = Buffer.concat([Buffer.from([0]), Buffer.alloc(width * 4, grey)])
  const idat = deflateSync(Buffer.concat(Array(height).fill(row)))
  return Buffer.concat([SIGNATURE, chunk('IHDR', ihdr), ...extra, ...(parts ?? [idat]).map(data => chunk('IDAT', data)), chunk('IEND')])
}

// Stands in for the server's logo store and its account checks.
// Ayşe manages portal and shop. Both are paid. Bora manages nothing.
function trial({paid = new Set(['portal', 'shop'])} = {}) {
  const logos = new Map([['portal', png({grey: 0x10})], ['shop', png({grey: 0x20})]])
  const saves = []
  const managers = new Map([['ayse', new Set(['portal', 'shop'])]])
  const service = new AppLogos({
    authorize: async ({token, application}) => managers.get(token)?.has(application) === true,
    entitled: async application => paid.has(application),
    store: {
      save: async (application, bytes) => {
        saves.push(application)
        logos.set(application, Buffer.from(bytes))
      },
      load: async application => logos.get(application) ?? null,
    },
  })
  return {service, logos, saves, paid}
}

test('ID-167 A: a brand right and a valid PNG change the logo of the chosen application only', async () => {
  const {service, saves} = trial()
  const fresh = png({grey: 0xee})
  const shopBefore = (await service.show('shop')).body

  assert.deepEqual(await service.upload({token: 'ayse', application: 'portal', file: {name: 'logo.png', bytes: fresh}}),
    {status: 'saved', application: 'portal', width: 2, height: 2})

  const shown = await service.show('portal')
  assert.deepEqual(shown.body, fresh)
  assert.equal(shown.headers['Content-Type'], 'image/png')
  assert.equal(shown.headers['X-Content-Type-Options'], 'nosniff')
  assert.match(shown.headers['Content-Security-Policy'], /sandbox/)
  assert.deepEqual((await service.show('shop')).body, shopBefore)
  assert.deepEqual(saves, ['portal'])
})

test('ID-167 B: an HTML file named as PNG is refused and the old logo stays', async () => {
  const {service, saves} = trial()
  const before = (await service.show('portal')).body
  const html = Buffer.from('<!doctype html><script>fetch("https://track.example/x")</script>')

  await assert.rejects(
    service.upload({token: 'ayse', application: 'portal', file: {name: 'logo.png', type: 'image/png', bytes: html}}),
    /Dosya PNG değil/)

  assert.deepEqual(saves, [])
  assert.deepEqual((await service.show('portal')).body, before)
})

test('ID-167: a PNG with a hidden tail, a broken checksum or huge size is refused', async () => {
  const {service, saves} = trial()
  const tail = Buffer.concat([png(), Buffer.from('<script>alert(1)</script>')])
  const broken = png()
  broken[broken.length - 20] ^= 0xff
  for (const bytes of [tail, broken, Buffer.alloc(0), png().subarray(0, 40)]) {
    await assert.rejects(service.upload({token: 'ayse', application: 'portal', file: {bytes}}), /Dosya PNG değil/)
  }
  await assert.rejects(service.upload({token: 'ayse', application: 'portal', file: {bytes: png({width: 4096, height: 1})}}),
    /Logo boyutu çok büyük/)
  assert.deepEqual(saves, [])
})

test('ID-167: a text chunk with a tracking address is dropped', async () => {
  const {service, logos} = trial()
  const comment = chunk('tEXt', Buffer.from('Comment\0https://track.example/pixel', 'latin1'))
  await service.upload({token: 'ayse', application: 'portal', file: {bytes: png({grey: 0xee, extra: [comment]})}})

  assert.deepEqual(logos.get('portal'), png({grey: 0xee}))
  assert.equal(logos.get('portal').includes('track.example'), false)
})

test('ID-167: without the right to manage or a paid brand right nothing changes', async () => {
  const {service, saves, paid} = trial()
  await assert.rejects(service.upload({token: 'bora', application: 'portal', file: {bytes: png()}}), /Bu uygulama için yetkiniz yok/)
  await assert.rejects(service.upload({token: 'ayse', application: '../portal', file: {bytes: png()}}), /Geçersiz uygulama/)

  paid.delete('portal')
  await assert.rejects(service.upload({token: 'ayse', application: 'portal', file: {bytes: png()}}), /Bu uygulamanın marka hakkı yok/)
  assert.deepEqual(saves, [])
  // An application without the paid right shows the default logo.
  assert.equal(await service.show('portal'), null)
})

test('ID-167: a valid checksum cannot hide corrupt or oversized compressed pixels', async () => {
  const {service, saves} = trial()
  const rows = Buffer.alloc(18)
  const badFilter = Buffer.from(rows)
  badFilter[9] = 5
  const compressed = deflateSync(rows)
  for (const data of [
    Buffer.alloc(0), Buffer.from('invalid'), compressed.subarray(0, -1),
    Buffer.concat([compressed, Buffer.from('tail')]), deflateSync(rows.subarray(1)),
    deflateSync(Buffer.alloc(1_000_000)), deflateSync(badFilter),
  ]) {
    const bytes = png({parts: [data]})
    await assert.rejects(service.upload({token: 'ayse', application: 'portal', file: {bytes}}), /Dosya PNG değil/)
  }
  assert.deepEqual(saves, [])
})

test('ID-167: split IDAT chunks form one compressed stream, including Adam7 images', async () => {
  const {service} = trial()
  for (const interlace of [0, 1]) {
    // Two RGBA rows, or three nonempty passes covering 1, 1 and 2 pixels.
    const data = deflateSync(Buffer.alloc(interlace ? 19 : 18))
    const bytes = png({parts: [data.subarray(0, 3), data.subarray(3)], interlace})
    const result = await service.upload({token: 'ayse', application: 'portal', file: {bytes}})
    assert.equal(result.status, 'saved')
    assert.deepEqual((await service.show('portal')).body, bytes)
  }
})
