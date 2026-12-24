// Stores and serves the sign-in logo of one paid application.
// The server decides the file type from the bytes. The name and type the browser sends are ignored.
// Only a well formed PNG is kept. Text chunks and other extras are dropped, so no address rides along.
import {crc32, inflateSync} from 'node:zlib'

const SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
// Chunks that only describe pixels and colours. Every other ancillary chunk is dropped.
const KEEP = new Set(['IHDR', 'PLTE', 'IDAT', 'IEND', 'tRNS', 'gAMA', 'cHRM', 'sRGB', 'pHYs'])
// Allowed bit depths for each colour type.
const DEPTHS = new Map([[0, [1, 2, 4, 8, 16]], [2, [8, 16]], [3, [1, 2, 4, 8]], [4, [8, 16]], [6, [8, 16]]])
const SEGMENT = /^[A-Za-z0-9._~-]+$/
const MAX_BYTES = 512 * 1024
const MAX_SIDE = 2048

const notPng = () => new Error('Dosya PNG değil')

function segment(value, message) {
  if (typeof value !== 'string' || !SEGMENT.test(value) || value === '.' || value === '..') throw new TypeError(message)
  return value
}

function header(data) {
  if (data.length !== 13) throw notPng()
  const width = data.readUInt32BE(0)
  const height = data.readUInt32BE(4)
  const colorType = data[9]
  if (width < 1 || height < 1) throw notPng()
  if (!DEPTHS.get(colorType)?.includes(data[8]) || data[10] !== 0 || data[11] !== 0 || data[12] > 1) throw notPng()
  if (width > MAX_SIDE || height > MAX_SIDE) throw new Error('Logo boyutu çok büyük')
  const channels = [1, 0, 3, 1, 2, 0, 4][colorType]
  return {width, height, colorType, bits: channels * data[8], interlace: data[12]}
}

// Each nonempty Adam7 pass has its own packed scanlines and one filter byte per row.
// The header limits the image to 2048 × 2048, with at most eight bytes per pixel.
function checkScanlines({width, height, bits, interlace}, parts) {
  const passes = interlace
    ? [[0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4],
       [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2]]
    : [[0, 0, 1, 1]]
  const filters = []
  let size = 0
  for (const [x, y, dx, dy] of passes) {
    if (x >= width || y >= height) continue
    const pixels = Math.ceil((width - x) / dx)
    const stride = 1 + Math.ceil(pixels * bits / 8)
    for (let row = y; row < height; row += dy) {
      filters.push(size)
      size += stride
    }
  }

  const compressed = Buffer.concat(parts)
  let decoded
  try {
    decoded = inflateSync(compressed, {maxOutputLength: size, info: true})
  } catch {
    throw notPng()
  }
  if (decoded.engine.bytesWritten !== compressed.length || decoded.buffer.length !== size) throw notPng()
  if (filters.some(offset => decoded.buffer[offset] > 4)) throw notPng()
}

// Reads the whole file chunk by chunk and checks every checksum.
// Nothing may follow the end chunk, so an HTML or script tail is refused.
export function cleanPng(input) {
  if (!(input instanceof Uint8Array)) throw notPng()
  const bytes = Buffer.from(input.buffer, input.byteOffset, input.byteLength)
  if (bytes.length > MAX_BYTES) throw new Error('Logo dosyası çok büyük')
  if (bytes.length < SIGNATURE.length || !bytes.subarray(0, SIGNATURE.length).equals(SIGNATURE)) throw notPng()
  const kept = [SIGNATURE]
  const parts = []
  let previous
  const seen = new Set()
  let info
  let at = SIGNATURE.length
  let ended = false
  while (!ended) {
    if (at + 12 > bytes.length) throw notPng()
    const length = bytes.readUInt32BE(at)
    const end = at + 12 + length
    if (length > 0x7fffffff || end > bytes.length) throw notPng()
    const type = bytes.toString('latin1', at + 4, at + 8)
    if (!/^[A-Za-z]{4}$/.test(type)) throw notPng()
    if (crc32(bytes.subarray(at + 4, at + 8 + length)) !== bytes.readUInt32BE(at + 8 + length)) throw notPng()
    const data = bytes.subarray(at + 8, at + 8 + length)
    if ((seen.size === 0) !== (type === 'IHDR')) throw notPng()
    if (type === 'IHDR') info = header(data)
    if (type === 'IDAT') {
      if (parts.length && previous !== 'IDAT') throw notPng()
      if (info.colorType === 3 && !seen.has('PLTE')) throw notPng()
      parts.push(data)
    }
    previous = type
    if (type === 'IEND') {
      if (length !== 0) throw notPng()
      ended = true
    }
    if (KEEP.has(type)) kept.push(bytes.subarray(at, end))
    // An unknown critical chunk changes how the picture is read. It is refused, not dropped.
    else if (type[0] >= 'A' && type[0] <= 'Z') throw notPng()
    seen.add(type)
    at = end
  }
  if (at !== bytes.length || !seen.has('IDAT')) throw notPng()
  checkScanlines(info, parts)
  return Object.freeze({width: info.width, height: info.height, bytes: Buffer.concat(kept)})
}

// Server side logos of paid applications.
//
// authorize({token, application}) resolves to true only when the signed-in caller may manage that application.
// entitled(application) resolves to true only while the application has the paid brand right.
// store keeps one logo for each application:
//   save(application, bytes)   replaces the logo of this application only
//   load(application)          the stored bytes or null
export class AppLogos {
  #authorize
  #entitled
  #store

  constructor({authorize, entitled, store} = {}) {
    if (typeof authorize !== 'function') throw new TypeError('Geçersiz yetki denetimi')
    if (typeof entitled !== 'function') throw new TypeError('Geçersiz marka hakkı denetimi')
    if (!store || typeof store.save !== 'function' || typeof store.load !== 'function') throw new TypeError('Geçersiz logo deposu')
    this.#authorize = authorize
    this.#entitled = entitled
    this.#store = store
  }

  async #hasRight(application) {
    try {
      return (await this.#entitled(application)) === true
    } catch {
      throw new Error('Marka hakkı denetlenemedi')
    }
  }

  // input is {token, application, file}. file.bytes holds the upload.
  // Every check runs before the save. A refused file leaves the old logo as it was.
  async upload(input) {
    if (!input || typeof input !== 'object' || typeof input.token !== 'string' || input.token === '') {
      throw new TypeError('Geçersiz oturum')
    }
    const application = segment(input.application, 'Geçersiz uygulama')
    let allowed
    try {
      allowed = await this.#authorize({token: input.token, application})
    } catch {
      allowed = false
    }
    if (allowed !== true) throw new Error('Bu uygulama için yetkiniz yok')
    if (!await this.#hasRight(application)) throw new Error('Bu uygulamanın marka hakkı yok')
    const png = cleanPng(input.file?.bytes)
    try {
      await this.#store.save(application, png.bytes)
    } catch {
      throw new Error('Logo kaydedilemedi')
    }
    return Object.freeze({status: 'saved', application, width: png.width, height: png.height})
  }

  // The logo of this application only, ready to send, or null for the default logo.
  // The stored bytes are checked again. The headers stop the browser from reading them as a page.
  async show(application) {
    const name = segment(application, 'Geçersiz uygulama')
    if (!await this.#hasRight(name)) return null
    let stored
    try {
      stored = await this.#store.load(name)
    } catch {
      throw new Error('Logo okunamadı')
    }
    if (stored === null || stored === undefined) return null
    const png = cleanPng(stored)
    return Object.freeze({
      body: png.bytes,
      headers: Object.freeze({
        'Content-Type': 'image/png',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; sandbox",
        'Content-Disposition': 'inline; filename="logo.png"',
      }),
    })
  }
}
