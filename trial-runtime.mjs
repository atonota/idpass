import {execFile, spawn} from 'node:child_process'
import {createServer} from 'node:net'
import {once} from 'node:events'
import {promisify} from 'node:util'

const execute = promisify(execFile)

// Resolve once, then pin every operation to the same local engine, including cleanup.
export class DockerRuntime {
  #env
  #socket

  constructor({env = process.env} = {}) {
    if (env.DOCKER_HOST && !env.DOCKER_HOST.startsWith('unix:///')) {
      throw new Error('cluster trial runs only on the local Docker daemon')
    }
    this.#env = {...env}
  }

  async #localSocket() {
    const socket = this.#env.DOCKER_HOST ?? (await execute('docker',
      ['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], {env: this.#env})).stdout.trim()
    if (!socket.startsWith('unix:///')) throw new Error('Deneme yalnız yerel bağlantıda çalışır')
    return socket
  }

  async #settings(env = {}) {
    this.#socket ??= this.#localSocket()
    const settings = {...this.#env, ...env, DOCKER_HOST: await this.#socket}
    delete settings.DOCKER_CONTEXT
    return settings
  }

  // Internal networks cannot publish a port. Keep the network closed and carry
  // the local trial's HTTP stream over the same engine socket used for creation.
  // `target` is the port inside the container. Keycloak answers on 8080 unless a trial asks otherwise.
  async forwardKeycloak(id, port, {target = 8080} = {}) {
    const valid = value => Number.isInteger(value) && value >= 1024 && value <= 65535
    if (!/^[0-9a-f]{64}$/.test(id) || !valid(port) || !valid(target)) {
      throw new Error('Geçersiz deneme bağlantısı')
    }
    const env = await this.#settings()
    const sockets = new Set()
    const server = createServer(socket => {
      sockets.add(socket)
      // Only the container ID and the checked port number vary. No request data enters the command.
      const relay = `exec 3<>/dev/tcp/127.0.0.1/${target} || exit 1; cat <&3 & reader=$!; cat >&3; kill "$reader" 2>/dev/null || true`
      const child = spawn('docker', ['exec', '-i', id, '/bin/bash', '-c', relay], {
        env, stdio: ['pipe', 'pipe', 'ignore'],
      })
      const stop = () => socket.destroy()
      socket.setTimeout(30000, stop)
      socket.on('error', stop)
      child.on('error', stop)
      child.stdin.on('error', stop)
      child.stdout.on('error', stop)
      socket.on('close', () => {
        sockets.delete(socket)
        child.stdin.end()
        child.kill()
      })
      socket.pipe(child.stdin)
      child.stdout.pipe(socket)
    })
    server.maxConnections = 16
    server.listen(port, '127.0.0.1')
    await once(server, 'listening')
    return async () => {
      const closed = once(server, 'close')
      server.close()
      for (const socket of sockets) socket.destroy()
      await closed
    }
  }

  async exec(args, {env = {}} = {}) {
    const settings = await this.#settings(env)
    try {
      return await execute('docker', args, {env: settings, maxBuffer: 16 * 1024 * 1024})
    } catch (error) {
      throw new Error(`docker ${args[0]} çalışmadı, kod ${error.code}`)
    }
  }
}
