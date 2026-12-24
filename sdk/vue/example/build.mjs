import {copyFileSync, mkdirSync} from 'node:fs'
import {dirname, join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {build} from 'esbuild'

const root = dirname(fileURLToPath(import.meta.url))
const out = join(root, 'dist')
const url = process.env.IDPASS_URL ?? 'http://localhost:8080'
const realm = process.env.IDPASS_REALM ?? 'idpass-local'
const clientId = process.env.IDPASS_CLIENT ?? 'idpass-local'

mkdirSync(out, {recursive: true})
await build({
  absWorkingDir: root,
  entryPoints: ['src/main.mjs'],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  outfile: join(out, 'app.js'),
  define: {
    IDPASS_URL: JSON.stringify(url),
    IDPASS_REALM: JSON.stringify(realm),
    IDPASS_CLIENT: JSON.stringify(clientId),
    'process.env.NODE_ENV': '"production"',
    __VUE_OPTIONS_API__: 'false',
    __VUE_PROD_DEVTOOLS__: 'false',
    __VUE_PROD_HYDRATION_MISMATCH_DETAILS__: 'false',
  },
})
copyFileSync(join(root, 'index.html'), join(out, 'index.html'))
