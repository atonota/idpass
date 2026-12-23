import {execFile} from 'node:child_process'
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

  async exec(args, {env = {}} = {}) {
    this.#socket ??= this.#localSocket()
    const settings = {...this.#env, ...env, DOCKER_HOST: await this.#socket}
    delete settings.DOCKER_CONTEXT
    try {
      return await execute('docker', args, {env: settings, maxBuffer: 16 * 1024 * 1024})
    } catch (error) {
      throw new Error(`docker ${args[0]} çalışmadı, kod ${error.code}`)
    }
  }
}
