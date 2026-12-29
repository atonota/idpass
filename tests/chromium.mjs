// A real Chromium for the browser tests, driven over the DevTools protocol. No extra package is needed.
import {spawn} from 'node:child_process'
import {existsSync, readFileSync, rmSync} from 'node:fs'
import {join} from 'node:path'

// Chromium creates the file first and writes its two lines later. A busy machine can need more than ten seconds.
async function connect(portFile, limitMs) {
  for (const end = Date.now() + limitMs; Date.now() < end;) {
    const [port, path] = existsSync(portFile) ? readFileSync(portFile, 'utf8').trim().split('\n') : []
    if (path) {
      const socket = new WebSocket(`ws://127.0.0.1:${port}${path}`)
      await new Promise((done, fail) => { socket.onopen = done; socket.onerror = () => fail(new Error('Chromium bağlantısı açılmadı.')) })
      return socket
    }
    await new Promise(done => setTimeout(done, 50))
  }
  throw new Error(`Chromium ${limitMs / 1000} saniyede açılmadı.`)
}

/**
 * Opens Chromium with an empty profile folder and returns send(method, params, sessionId), on(listener)
 * and close(). Every wait has a limit. close() and a failed start end Chromium and delete the profile.
 */
export async function openChromium({binary, profile, args = [], limitMs = 30_000}) {
  const proc = spawn(binary, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', ...args, 'about:blank'], {stdio: 'ignore'})
  const gone = new Promise(done => { proc.once('exit', done); proc.once('error', done) })
  const stop = async () => {
    proc.kill('SIGKILL')
    await gone
    rmSync(profile, {recursive: true, force: true, maxRetries: 5})
  }
  let socket
  try {
    socket = await connect(join(profile, 'DevToolsActivePort'), limitMs)
  } catch (error) {
    // A Chromium that stays open keeps this process alive, and the run ends only at the job's time limit.
    await stop()
    throw error
  }
  let next = 0
  const waiting = new Map()
  const listeners = new Set()
  socket.onmessage = ({data}) => {
    const message = JSON.parse(data)
    if (!message.id) {
      for (const listener of listeners) listener(message)
      return
    }
    const entry = waiting.get(message.id)
    waiting.delete(message.id)
    if (message.error) entry?.fail(new Error(message.error.message))
    else entry?.done(message.result)
  }
  return {
    send: (method, params = {}, sessionId) => new Promise((done, fail) => {
      const id = ++next
      const timer = setTimeout(() => { waiting.delete(id); fail(new Error(`Chromium yanıt vermedi: ${method}`)) }, limitMs)
      waiting.set(id, {done: value => { clearTimeout(timer); done(value) }, fail: error => { clearTimeout(timer); fail(error) }})
      socket.send(JSON.stringify({id, method, params, sessionId}))
    }),
    on(listener) { listeners.add(listener); return () => listeners.delete(listener) },
    async close() {
      socket.close()
      await stop()
    },
  }
}
