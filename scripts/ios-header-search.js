const fs = require('node:fs'),
  path = require('node:path'),
  // Same directory the per-file compiler flags in plugin.xml point at. It is a
  // build-setting value, so the quotes protect project paths that contain spaces.
  includeDirectory =
    '$(SRCROOT)/$(TARGET_NAME)/Plugins/cordova-plugin-crypto-argon2/vendor/argon2/include',
  // One XCBuildConfiguration block: head (with the optional xcconfig
  // reference), buildSettings body, tail.
  configurationBlock =
    /(\t\t[0-9A-F]{24} \/\* [^*]+ \*\/ = \{\n\t\t\tisa = XCBuildConfiguration;\n(?:\t\t\tbaseConfigurationReference = [^;]+;\n)?\t\t\tbuildSettings = \{\n)([\s\S]*?)(\n\t\t\t\};\n\t\t\tname = [^;]+;\n\t\t\};)/g

/**
 * Add the vendored Argon2 include directory to HEADER_SEARCH_PATHS of the app
 * target so the Swift bridging header (TCArgon2Bridge.h) compiles in a freshly
 * created iOS project. The per-file flags in plugin.xml only cover the six C
 * sources; the bridging header is compiled outside them. The setting is scoped
 * to the app target and written into the project, so a release no longer needs
 * a command-line HEADER_SEARCH_PATHS override (which also reaches every Pod).
 *
 * @param {string} text Contents of project.pbxproj.
 * @returns {string} The project text; unchanged when every app configuration
 *   already carries the directory (idempotent, safe on every prepare).
 * @throws {Error} When no app target configuration (the ones that name
 *   SWIFT_OBJC_BRIDGING_HEADER) exists, or one already sets its own
 *   HEADER_SEARCH_PATHS; failing is safer than guessing how to merge.
 */
function addHeaderSearchPath(text) {
  let found = 0

  const entry = '"\\"' + includeDirectory + '\\""',
    result = text.replace(configurationBlock, (block, head, body, tail) => {
      // Only the application target configurations use the bridging header.
      if (!body.includes('SWIFT_OBJC_BRIDGING_HEADER')) return block

      found++

      if (body.includes(includeDirectory)) return block

      if (body.includes('HEADER_SEARCH_PATHS'))
        throw new Error(
          'The app target already sets HEADER_SEARCH_PATHS; add the Argon2 include directory by hand.'
        )

      const setting =
        '\t\t\t\tHEADER_SEARCH_PATHS = (\n' +
        '\t\t\t\t\t"$(inherited)",\n' +
        '\t\t\t\t\t' +
        entry +
        ',\n' +
        '\t\t\t\t);'

      return head + body + '\n' + setting + tail
    })

  if (!found)
    throw new Error(
      'No app target configuration with a Swift bridging header was found in project.pbxproj.'
    )

  return result
}

/**
 * Cordova hook (after_prepare, iOS only): apply addHeaderSearchPath to the
 * generated Xcode project.
 *
 * @param {{opts: {projectRoot: string, cordova?: {platforms?: string[]},
 *   platforms?: string[]}}} context Cordova hook context.
 * @throws {Error} When the Xcode project is missing or cannot be patched.
 */
module.exports = (context) => {
  const platforms =
    context.opts.cordova?.platforms || context.opts.platforms || []

  if (!platforms.includes('ios')) return

  const directory = path.join(context.opts.projectRoot, 'platforms/ios'),
    projects = fs.existsSync(directory)
      ? fs.readdirSync(directory).filter((name) => name.endsWith('.xcodeproj'))
      : []

  if (projects.length !== 1)
    throw new Error('Expected exactly one Xcode project in platforms/ios.')

  const file = path.join(directory, projects[0], 'project.pbxproj'),
    source = fs.readFileSync(file, 'utf8'),
    updated = addHeaderSearchPath(source)

  if (updated !== source) fs.writeFileSync(file, updated)
}

module.exports.addHeaderSearchPath = addHeaderSearchPath
