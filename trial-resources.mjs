// A name can belong to an existing container or be reused after startup.
// Only the immutable IDs returned by successful create commands belong to this trial.
export class TrialResources {
  #runtime
  #network
  #containers = new Map()

  constructor(runtime) { this.#runtime = runtime }

  // `beforeStart(id)` runs after the container exists and before it starts, for example to copy a file in.
  async create(args, {beforeStart, ...options} = {}) {
    const network = args[0] === 'network' && args[1] === 'create'
    if (network && this.#network) throw new Error('Deneme ağı zaten açık')
    if (!network && (args[0] !== 'run' || !args.includes('--name') || !this.#network)) {
      throw new Error('Geçersiz deneme komutu')
    }
    const command = network ? args : ['create', ...args.slice(2)]
    const {stdout} = await this.#runtime.exec(command, options)
    const id = stdout.trim()
    if (!/^[0-9a-f]{64}$/.test(id)) throw new Error('Deneme kaynağının kimliği alınamadı')
    if (network) this.#network = id
    else {
      const name = args[args.indexOf('--name') + 1]
      if (this.#containers.has(name)) {
        await this.#runtime.exec(['rm', '-f', '-v', id]).catch(() => {})
        throw new Error('Bu adla açık bir deneme sunucusu zaten var')
      }
      this.#containers.set(name, id)
      if (beforeStart) await beforeStart(id)
      await this.#runtime.exec(['start', id])
    }
  }

  container(name) {
    const id = this.#containers.get(name)
    if (!id) throw new Error('Bu sunucu denemeye ait değil')
    return id
  }

  async removeContainer(name) {
    const id = this.container(name)
    await this.#runtime.exec(['rm', '-f', '-v', id])
    this.#containers.delete(name)
  }

  async remove() {
    const failures = []
    for (const [name, id] of this.#containers) {
      try {
        await this.#runtime.exec(['rm', '-f', '-v', id])
        this.#containers.delete(name)
      } catch (error) { failures.push(error) }
    }
    if (failures.length) throw new AggregateError(failures, 'Deneme sunucuları kaldırılamadı')
    if (this.#network) {
      await this.#runtime.exec(['network', 'rm', this.#network])
      this.#network = undefined
    }
  }
}
