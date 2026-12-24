const fs = require('fs')
const path = require('path')
const {getDefaultConfig, mergeConfig} = require('@react-native/metro-config')

const defaults = getDefaultConfig(__dirname)
// Inside the idpass repository the package is linked from three folders up. Metro must watch it there.
const repo = path.resolve(__dirname, '../../..')
const linked = fs.existsSync(path.join(repo, 'sdk/reactnative/login.mjs'))

// The idpass package ships .mjs files and names them in package exports.
module.exports = mergeConfig(defaults, {
  watchFolders: linked ? [repo] : [],
  resolver: {
    sourceExts: [...defaults.resolver.sourceExts, 'mjs'],
    unstable_enablePackageExports: true,
  },
})
