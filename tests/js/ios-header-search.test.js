import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { it as test } from 'mocha'

const require = createRequire(import.meta.url),
  hook = require('../../scripts/ios-header-search.js'),
  include =
    '"\\"$(SRCROOT)/$(TARGET_NAME)/Plugins/cordova-plugin-crypto-argon2/vendor/argon2/include\\""'

/**
 * Build a synthetic project.pbxproj with an app target configuration (names the
 * bridging header) and a project-level one (does not), using Cordova's layout.
 *
 * @param {string} extra Extra build setting lines for the app configuration.
 * @returns {string} Synthetic project text.
 */
function project(extra = '') {
  return [
    '/* Begin XCBuildConfiguration section */',
    '\t\t1A2B3C4D5E6F708192A3B4C5 /* Debug */ = {',
    '\t\t\tisa = XCBuildConfiguration;',
    '\t\t\tbuildSettings = {',
    '\t\t\t\tCLANG_ENABLE_OBJC_ARC = YES;',
    '\t\t\t};',
    '\t\t\tname = Debug;',
    '\t\t};',
    '\t\t2A2B3C4D5E6F708192A3B4C5 /* Debug */ = {',
    '\t\t\tisa = XCBuildConfiguration;',
    '\t\t\tbaseConfigurationReference = 90EB303F2C6DD87600CEEB2F /* build-debug.xcconfig */;',
    '\t\t\tbuildSettings = {',
    '\t\t\t\tSWIFT_OBJC_BRIDGING_HEADER = "$(TARGET_NAME)/Bridging-Header.h";',
    extra,
    '\t\t\t};',
    '\t\t\tname = Debug;',
    '\t\t};',
    '/* End XCBuildConfiguration section */'
  ]
    .filter(Boolean)
    .join('\n')
}

test('Argon2 include directory is added to the app target only and is idempotent', () => {
  const once = hook.addHeaderSearchPath(project())

  assert.equal(once.split(include).length - 1, 1)
  assert.match(once, /HEADER_SEARCH_PATHS = \(\n\t+"\$\(inherited\)",\n/)
  // The project-level configuration keeps its settings untouched.
  assert.ok(
    once.includes('CLANG_ENABLE_OBJC_ARC = YES;\n\t\t\t};'),
    'project-level configuration changed'
  )
  assert.equal(hook.addHeaderSearchPath(once), once)
})

test('The hook fails instead of guessing when the target cannot be patched', () => {
  assert.throws(
    () => hook.addHeaderSearchPath('/* empty */'),
    /No app target configuration/
  )
  assert.throws(
    () => hook.addHeaderSearchPath(project('\t\t\t\tHEADER_SEARCH_PATHS = "x";')),
    /already sets HEADER_SEARCH_PATHS/
  )
})
