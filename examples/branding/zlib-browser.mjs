// cloud/badge.mjs loads cloud/logo.mjs. logo.mjs imports node:zlib and uses the Node Buffer when it loads.
// The browser has neither. The import map points node:zlib to this file, which loads before logo.mjs runs.
// Logo cleaning runs only on the server. This page never asks for a logo.
// So the zlib functions throw, and nothing is cleaned in the browser.
// Buffer.from here only lets logo.mjs build its PNG signature constant. It is set only when no Buffer exists.
if (globalThis.Buffer === undefined) {
  Object.defineProperty(globalThis, 'Buffer', {
    value: Object.freeze({from: bytes => Uint8Array.from(bytes)}),
    configurable: true,
  })
}

export function crc32() {
  throw new Error('Logo tarayıcıda temizlenmez')
}

export function inflateSync() {
  throw new Error('Logo tarayıcıda temizlenmez')
}
