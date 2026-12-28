// LIMIT-ID: code files stay at most 999 lines. Old large files may only shrink.
// Each case runs the CI entry point (scripts/line-limit.mjs) on an isolated git repository.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {dirname, join} from 'node:path'
import {fileURLToPath} from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const script = join(root, 'scripts', 'line-limit.mjs')

const lines = (n, text = 'x') => Array.from({length: n}, (_, i) => `${text}${i}\n`).join('')

function sandbox(files, baseline) {
  const dir = mkdtempSync(join(tmpdir(), 'limit-id-'))
  for (const [path, body] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), {recursive: true})
    writeFileSync(join(dir, path), body)
  }
  if (baseline) writeFileSync(join(dir, 'line-limit-baseline.json'), JSON.stringify(baseline, null, 2) + '\n')
  execFileSync('git', ['init', '-q'], {cwd: dir})
  execFileSync('git', ['add', '-A'], {cwd: dir})
  return dir
}

function run(dir) {
  const r = spawnSync(process.execPath, [script, '--baseline', 'line-limit-baseline.json'], {cwd: dir, encoding: 'utf8'})
  return {code: r.status, out: r.stdout + r.stderr}
}

test('999 satır geçer, 1000 satır kalır; testler ve üretilen kaynak dahil, salt veri hariç', (t) => {
  const ok = sandbox({
    'ok.mjs': lines(999),
    'no-final-newline.py': lines(998) + 'last',
    'data.json': lines(5000),
    'Cargo.lock': lines(5000),
    'README.md': lines(5000),
  })
  t.after(() => rmSync(ok, {recursive: true, force: true}))
  const pass = run(ok)
  assert.equal(pass.code, 0, pass.out)

  const bad = sandbox({
    'ok.mjs': lines(999),
    'big.mjs': lines(1000),
    'tests/big.test.mjs': lines(1000),
    'sdk/generated/client.ts': lines(1000),
    'last-line.py': lines(999) + 'no newline',
  })
  t.after(() => rmSync(bad, {recursive: true, force: true}))
  const fail = run(bad)
  assert.equal(fail.code, 1, fail.out)
  for (const path of ['big.mjs', 'tests/big.test.mjs', 'sdk/generated/client.ts', 'last-line.py']) {
    assert.match(fail.out, new RegExp(`${path.replace(/[.]/g, '\\.')}: 1000 satır`))
  }
  assert.doesNotMatch(fail.out, /ok\.mjs/)
})

test('eski büyük dosya yalnız küçülür, sıfır borçta istisna kalmaz', (t) => {
  const baseline = {'old.mjs': 1200, 'gone.mjs': 1500, 'paid.mjs': 1100}
  const cases = [
    // [old.mjs lines, paid.mjs lines, gone.mjs present, expected code, expected message]
    [1200, 1100, true, 0, null],
    [1201, 1100, true, 1, /old\.mjs: 1201 satır.*1200/],
    [1150, 1100, true, 1, /old\.mjs: 1150 satır.*sınırı 1150/],
    [1200, 999, true, 1, /paid\.mjs: 999 satır.*istisnayı kaldırın/],
    [1200, 1100, false, 1, /gone\.mjs: dosya yok.*istisnayı kaldırın/],
  ]
  for (const [oldLines, paidLines, keepGone, code, message] of cases) {
    const files = {'old.mjs': lines(oldLines), 'paid.mjs': lines(paidLines)}
    if (keepGone) files['gone.mjs'] = lines(1500)
    const dir = sandbox(files, baseline)
    t.after(() => rmSync(dir, {recursive: true, force: true}))
    const r = run(dir)
    assert.equal(r.code, code, `${oldLines}/${paidLines}/${keepGone}: ${r.out}`)
    if (message) assert.match(r.out, message)
  }
})

test('CI denetimi depoda çalışır ve geçer', () => {
  const workflow = readFileSync(join(root, '.github', 'workflows', 'test.yml'), 'utf8')
  assert.match(workflow, /- run: node scripts\/line-limit\.mjs\n/)
  const r = spawnSync(process.execPath, [script], {cwd: root, encoding: 'utf8'})
  assert.equal(r.status, 0, r.stdout + r.stderr)
})
