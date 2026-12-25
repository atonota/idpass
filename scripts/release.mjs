// Builds the release files for one commit: the npm tarball and its SHA256SUMS file.
// It never publishes, tags or uploads anything. Publishing stays a human step (docs/surum/README.md).
//
// Usage: node scripts/release.mjs <output folder>
import {execFileSync} from 'node:child_process'
import {createHash} from 'node:crypto'
import {existsSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs'
import {join, resolve} from 'node:path'
import {fileURLToPath} from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const NOTES_DIR = join(root, 'docs', 'surum')

/** Path of the release notes for a version, for example docs/surum/0.1.0.md. */
export function notesPath(version, notesDir = NOTES_DIR) {
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new TypeError('Geçersiz sürüm numarası: ' + version)
  return join(notesDir, version + '.md')
}

/**
 * Packs the package into outDir and writes SHA256SUMS next to it.
 * Refuses when the version has no release notes, so every published file has notes.
 */
export function buildRelease({outDir, notesDir = NOTES_DIR} = {}) {
  if (typeof outDir !== 'string' || !outDir) throw new TypeError('Çıktı klasörü gerekli')
  const {version} = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
  const notes = notesPath(version, notesDir)
  if (!existsSync(notes)) throw new Error(`${version} için sürüm notu yok: ${notes}`)
  const dir = resolve(outDir)
  mkdirSync(dir, {recursive: true})
  const [pack] = JSON.parse(execFileSync('npm', ['pack', '--pack-destination', dir, '--json', '--ignore-scripts'],
    {cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']}))
  const tarball = join(dir, pack.filename)
  const sha256 = createHash('sha256').update(readFileSync(tarball)).digest('hex')
  const sumsPath = join(dir, 'SHA256SUMS')
  writeFileSync(sumsPath, `${sha256}  ${pack.filename}\n`)
  return {version, file: pack.filename, tarball, sha256, sumsPath, entries: pack.entryCount}
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const outDir = process.argv[2]
  if (!outDir) {
    console.error('Kullanım: node scripts/release.mjs <çıktı klasörü>')
    process.exit(2)
  }
  const {tarball: _t, ...summary} = buildRelease({outDir})
  console.log(JSON.stringify(summary, null, 2))
}
