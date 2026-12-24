import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

test('ID-187: laravel Keycloak callback and session isolation', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'idpass-laravel-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  for (const file of ['composer.json', 'login.php']) {
    copyFileSync(new URL(`../sdk/laravel/${file}`, import.meta.url), join(cwd, file));
  }
  copyFileSync(new URL('./id-187.php', import.meta.url), join(cwd, 'test.php'));
  execFileSync('composer', ['install', '--no-plugins', '--no-scripts', '--no-dev',
    '--prefer-dist', '--no-progress', '--no-interaction', '--quiet'], { cwd, timeout: 240000 });
  execFileSync('php', ['test.php'], { cwd, timeout: 30000, stdio: 'inherit' });
});
