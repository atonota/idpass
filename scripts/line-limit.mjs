// CI check: every code file has at most 999 lines.
// Files that were already larger are listed in scripts/line-limit-baseline.json with their
// current line count. Such a file may only shrink. The listed count must match the file, so
// every shrink also lowers the limit. A listed file at 999 lines or fewer loses its entry.
// Tests and generated sources count as code. Pure data (JSON, lock files, docs) does not.
//
// Usage: node scripts/line-limit.mjs [--baseline <file>]   (run from the repository root)
import {execFileSync} from 'node:child_process'
import {existsSync, readFileSync} from 'node:fs'
import {extname, resolve} from 'node:path'
import {fileURLToPath} from 'node:url'

export const MAX_LINES = 999
export const DEFAULT_BASELINE = 'scripts/line-limit-baseline.json'

export const CODE_EXTENSIONS = new Set([
  '.mjs', '.cjs', '.js', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.vue', '.svelte',
  '.py', '.java', '.kt', '.kts', '.gradle', '.swift', '.dart', '.rs', '.go', '.cs',
  '.php', '.rb', '.c', '.h', '.cc', '.cpp', '.hpp', '.m', '.sh', '.bash',
  '.css', '.scss', '.html', '.ftl',
])

/** True when the path is a code file that the limit applies to. */
export function isCodeFile(path) {
  return CODE_EXTENSIONS.has(extname(path).toLowerCase())
}

/** Line count as an editor shows it: a last line without a newline still counts. */
export function countLines(text) {
  if (text.length === 0) return 0
  let n = 0
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) n++
  return text.endsWith('\n') ? n : n + 1
}

/** Tracked and new (not ignored) files of the git repository at cwd. */
export function listFiles(cwd) {
  const out = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
    {cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024})
  return [...new Set(out.split('\0').filter(Boolean))].sort()
}

/**
 * Compares code files with the limit and the baseline.
 * `lineCount(path)` returns the line count, or null when the file does not exist.
 * Returns a list of problems. An empty list means the check passes.
 */
export function checkLineLimits({files, lineCount, baseline = {}, max = MAX_LINES}) {
  const problems = []
  for (const path of files) {
    if (!isCodeFile(path) || Object.hasOwn(baseline, path)) continue
    const n = lineCount(path)
    if (n !== null && n > max) problems.push(`${path}: ${n} satır. Kod dosyası en çok ${max} satır olur.`)
  }
  for (const [path, limit] of Object.entries(baseline)) {
    if (!Number.isInteger(limit) || limit <= max) {
      problems.push(`${path}: istisna sınırı ${max} satırdan büyük bir tam sayı olmalı.`)
      continue
    }
    const n = lineCount(path)
    if (n === null) problems.push(`${path}: dosya yok, istisnayı kaldırın.`)
    else if (n <= max) problems.push(`${path}: ${n} satır. Borç bitti, istisnayı kaldırın.`)
    else if (n > limit) problems.push(`${path}: ${n} satır. Bu dosya ${limit} satırı aşamaz, yeni kodu ayrı dosyaya taşıyın.`)
    else if (n < limit) problems.push(`${path}: ${n} satır. Dosya küçüldü, istisnadaki sınırı ${n} yapın.`)
  }
  return problems
}

export function main(argv = process.argv.slice(2), cwd = process.cwd()) {
  const i = argv.indexOf('--baseline')
  const baselinePath = resolve(cwd, i === -1 ? DEFAULT_BASELINE : argv[i + 1] ?? '')
  const baseline = existsSync(baselinePath) ? JSON.parse(readFileSync(baselinePath, 'utf8')) : {}
  const lineCount = (path) => {
    const full = resolve(cwd, path)
    return existsSync(full) ? countLines(readFileSync(full, 'utf8')) : null
  }
  const problems = checkLineLimits({files: listFiles(cwd), lineCount, baseline})
  if (problems.length) {
    console.error(`Satır sınırı denetimi düştü (${problems.length}):`)
    for (const p of problems) console.error('  ' + p)
    return 1
  }
  console.log(`Satır sınırı denetimi geçti. ${Object.keys(baseline).length} eski dosya yalnız küçülebilir.`)
  return 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main()
}
