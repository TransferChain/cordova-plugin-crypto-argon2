# TransferChain Argon2 — developer guide

**Version:** 1.0.0. Derives raw keys with Argon2i, Argon2d and Argon2id. Argon2
version is fixed at **1.3 / 0x13**. Does not produce PHC strings or expose
pepper or associated-data parameters. [Installation and usage](README.md).

## Source map

| File                                        | Responsibility                                     |
| ------------------------------------------- | -------------------------------------------------- |
| [www/Argon2.js](www/Argon2.js)              | Unicode validation and binary salt                 |
| [Android](src/android/Argon2.java)          | argon2kt Java API, patched JNI, per-call buffers   |
| [iOS Swift](src/ios/Argon2.swift)           | Parameter validation, independent C context, GCD   |
| [Bridging header](src/ios/TCArgon2Bridge.h) | Swift → reference C access                         |
| [Reference C](src/ios/vendor/argon2)        | Versioned portable Argon2 sources                  |
| [plugin.xml](plugin.xml)                    | Maven version, compiled C sources and registration |

## API and parameters

```js
let key
try {
  key = await CryptoKit.Argon2.derive({
    password, salt, variant: 'argon2id', time: 3,
    memoryCost: 65536, parallelization: 4, keyLength: 32
  })
  await consumeKey(key)
} finally {
  key?.fill(0)
}
```

The example runs after deviceready. Inputs and consumer functions are supplied
by the caller; owned secret buffers are cleared when the operation finishes.
Details: [API](docs/API.md).

These values illustrate the contract. Do not adopt them as production policy
without measuring mobile-device latency and memory budgets.

| Parameter       | Contract                                             |
| --------------- | ---------------------------------------------------- |
| variant         | Required: argon2i, argon2d, argon2id                 |
| password        | String; at most 1024 UTF-16 code units; may be empty |
| salt            | Uint8Array/ArrayBuffer; 8–1024 bytes                 |
| time            | Integer; 1–10 passes                                 |
| memoryCost      | Integer **KiB**; from 8 × parallelization to 65,536  |
| parallelization | Integer; 1–4 logical lanes                           |
| keyLength       | Integer **bytes**; 4–1024                            |
| Result          | Promise<Uint8Array>; keyLength bytes                 |

All cost fields are mandatory; no defaults or silent clamping. Passwords are
processed as UTF-8, without normalization/trimming; lone surrogates are
rejected. Version the salt and all parameters with stored data.

Lane count does not represent the JS queue or the OS total thread count. Argon2
memory-block rounding may apply; do not silently replace stored parameters with
the rounded allocation size.

## Android: argon2kt

plugin.xml pins com.lambdapioneer.argon2kt:argon2kt:1.6.0. Java maps variant to
Argon2Mode and uses Argon2Version.V13. Password/salt are copied into direct
ByteBuffers; the result is obtained with rawHashAsByteArray. Input buffers, raw
hash and encoded output buffers are wiped after the work finishes.

Bouncy Castle is not used. Upgrading argon2kt requires more than changing the
Maven version: check JNI ABIs, direct-buffer behavior, native allocation
lifetimes and 16 KiB ELF alignment.

### Project JNI correction

[src/android/native/Argon2Jni.cpp](src/android/native/Argon2Jni.cpp) preserves
upstream JNI symbols. Results are allocated using JVM-owned
ByteBuffer.allocateDirect instead of malloc/NewDirectByteBuffer. Java finally
wipes these buffers; allocation reclamation belongs to the JVM lifecycle and is
not an immediate free guarantee. JNI class/field lookups are per-call; local JNI
references are not retained across threads. C error paths wipe allocated output
buffers.

Java Argon2Kt loads libtransferchain_argon2 through SoLoaderShim.
[argon2.gradle](src/android/argon2.gradle) connects the CMake target and removes
upstream libargon2jni/libargon2native copies from the APK. The Maven 1.6.0
Java/Kotlin interface is preserved. CMake compiles the same pinned reference C
source as iOS, using O2, stack protector, RELRO/NOW and 16 KiB ELF alignment.
All four Android ABIs are compiled. The JNI MIT license is in
native/LICENSE.argon2kt.

If these files change, run the -Xcheck:jni host test, all three variant vectors,
parallel-call test, Android APK content checks and sanitizer checks together. No
claim is made that all JVM/provider internal copies are wiped.

## iOS: Swift + reference C

Uses the portable reference C implementation; SIMD/CLI is not compiled. Swift
accesses the C API through TCArgon2Bridge.h. plugin.xml contains the complete
list of compiled C files. Merely copying a new source file is insufficient.

Source provenance:

| Source      | Pinned identity                                           |
| ----------- | --------------------------------------------------------- |
| argon2kt    | 1.6.0; commit 226d943ad1c6344a049c08a437e09688ceb07929    |
| Reference C | 20190702; commit 62358ba2123abd17fccf2a108a301d4b52c01a7c |

Preserve LICENSE and SHA256SUMS in the iOS vendor directory. The local
src/argon2.h forwarding header supports quoted includes. The vendored Blake2
headers also use `<argon2.h>`; all six reference C source registrations therefore
carry an explicit per-file include directory in plugin.xml. It expands from
`$(SRCROOT)/$(TARGET_NAME)/Plugins/cordova-plugin-crypto-argon2/vendor/argon2/include`
in Cordova's standard iOS target layout, including paths containing spaces.
Refresh the plugin through Cordova after changing these flags. Do not patch
vendored headers or rely on a machine-specific global HEADER_SEARCH_PATHS override.

The Swift bridging header (src/ios/TCArgon2Bridge.h) is compiled outside those
per-file flags and includes `vendor/argon2/include/argon2.h`. The iOS
`after_prepare` hook [scripts/ios-header-search.js](scripts/ios-header-search.js)
therefore writes the same include directory into HEADER_SEARCH_PATHS of the app
target configurations in the generated Xcode project, so a freshly created iOS
project compiles without a command-line `HEADER_SEARCH_PATHS` override (that
override would also reach every Pod). The hook is idempotent and fails when the
target cannot be found or already sets its own HEADER_SEARCH_PATHS. Its test is
[tests/js/ios-header-search.test.js](tests/js/ios-header-search.test.js).

## Thread, memory and error contract

Android uses the Cordova thread pool; iOS uses background execution. There is no
global BUSY guard; independent calls may run concurrently. The caller limits
concurrent jobs and the total memory budget. Dropping a JS Promise after actual
C computation has started does not cancel computation. The memory budget must
include transport/result buffers and other plugin operations in addition to
memoryCost.

Native error codes are INVALID_ARGUMENT, RESOURCE_LIMIT, OPERATION_FAILED;
Android native loading problems may produce NATIVE_UNAVAILABLE. Do not log
result/password contents.

## Development and verification

When adding a variant or parameter, change all three layers together: the www
metadata contract, Java/Swift bounds, and host/platform vectors. For example,
increasing the memoryCost ceiling is more than a number change; concurrency and
low-memory device policy must be measured again.

[Bridge tests](tests/js/bridge.test.js),
[Java tests](tests/native/Argon2Tests.java) and
[C reference](tests/reference/argon2-reference.c) are included in the plugin.
Preserve all three variants, Unicode, cost limits and concurrent-call isolation.
[Test setup](docs/TESTING.md) explains native harness requirements; host results
do not replace device memory profiling.
