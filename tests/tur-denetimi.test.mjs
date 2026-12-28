import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const text = readFileSync(new URL('../.github/workflows/tur-denetimi.yml', import.meta.url), 'utf8')
  .split('\n').filter((line) => !line.trimStart().startsWith('#')).join('\n');

test('PR türü denetimi tek ve sabit bir commit kodunu çağırır', () => {
  const uses = [...text.matchAll(/^\s*uses:\s*(\S+)$/gm)].map((m) => m[1]);
  assert.equal(uses.length, 1);
  const [path, sha] = uses[0].split('@');
  assert.equal(path, 'atonota/metaops/.github/workflows/tur-denetimi.yml');
  assert.match(sha, /^[0-9a-f]{40}$/);
  assert.deepEqual([...text.matchAll(/^\s*metaops-ref:\s*(\S+)$/gm)].map((m) => m[1]), [sha]);
});

test('PR türü denetimi PR içindeki kodu çalıştırmaz', () => {
  assert.doesNotMatch(text, /steps:|run:|secrets/);
});

test('PR türü denetimi izin verilen olayla başlar, başlık düzenlemesinde çalışmaz', () => {
  assert.match(text, /^on:\n  pull_request:\n    types: \[opened, reopened, synchronize\]$/m);
  assert.doesNotMatch(text, /pull_request_target/);
});
