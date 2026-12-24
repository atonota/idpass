import {defineConfig} from 'vite'

export default defineConfig({
  // The idpass package is linked from this repository. Keep its path so its imports
  // find the Capacitor plugins in this sample's node_modules.
  resolve: {preserveSymlinks: true},
  build: {outDir: 'dist', target: 'es2022'},
})
