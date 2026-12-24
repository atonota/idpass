import test from 'node:test'
import {execFileSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'

test('ID-201: rust OpenID Connect login', () => {
  execFileSync('cargo', ['test', '--locked'], {
    cwd: fileURLToPath(new URL('../sdk/rust/', import.meta.url)),
    stdio: 'inherit',
  })
})
