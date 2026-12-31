# Defender C++ Perspective

Fifteen standalone C++17 files that look at the **defensive side** of every
protection layer targeted by the Frida bypass script in `../main.js`
(`main.js` is intentionally left untouched).

These files are for **security engineering / detection research**: they show
why the bypass works, what artifacts remain observable from native code, and
how a defender can implement stronger, multi-layer checks. They are not an
offensive toolkit.

## Files

| File | Defender focus | Bypass layer in `main.js` |
|---|---|---|
| `defender_common.hpp` | Raw-syscall file helpers, result type, string/proc utilities | Shared |
| `01_frida_port_detection.cpp` | Kernel socket table check for Frida default ports (`/proc/net/tcp*`) | Part 0: `ServerSocket`/`Socket`/`connect` hooks |
| `02_process_detection.cpp` | Enumerate `/proc/<pid>/cmdline` + `comm` for `frida-server`, `linjector`, etc. | Part 1: `BufferedReader.readLine` filtering |
| `03_memory_map_integrity.cpp` | Parse `/proc/self/maps` for instrumentation names, RWX, anonymous exec regions | Part 13: libc `open`/`read`/`fgets` scrubbing |
| `04_thread_detection.cpp` | Scan `/proc/self/task/*/comm` for `gmain`, `gum-js-loop`, `pool-frida` | Part 14: Java `Thread` constructor rename |
| `05_file_and_root_detection.cpp` | Raw `faccessat`, mountinfo markers, SELinux checks | Parts 5 & 11: `File.exists`, `ClassLoader` hooks |
| `06_emulator_detection.cpp` | Multi-signal native property/device-node/kernel checks with scoring | Part 3: `Build`/`SystemProperties`/`TelephonyManager` spoofing |
| `07_debugger_detection.cpp` | Raw `TracerPid` check in main + every thread status file | Parts 1 & 4: `Debug.isDebuggerConnected`, `TracerPid` rewrite |
| `08_hook_integrity_detection.cpp` | `dl_iterate_phdr` module scan, W+X segments, executable `memfd:` mappings | Parts 0/6/9/11/13: hooking/registration |
| `09_tls_pinning.cpp` | Native OpenSSL SPKI SHA-256 pin verification (constant-time) + self-test | Part 9: Java `TrustManager`/`SSLContext`/OkHttp/WebView hooks |
| `10_runtime_self_protection.cpp` | Risk-scoring orchestrator, JSON report, server-side attestation guidance | Overall coordination |
| `11_talsec_freerasp_architecture.cpp` | Talsec/freeRASP integration flow, 16+5+1 callback surface, `killOnBypass` & contract audit | Part 6: Talsec callback hooks |
| `12_freerasp_framework_bridges.cpp` | How Flutter / React Native / KMP bridges forward events; native-vs-delivered event parity monitor | Part 6: Flutter/KMP/RN bridge hooks |
| `13_rasp_keyword_artifact_detection.cpp` | Consolidated RASP keyword scanner (Frida, root, Xposed, emulator, debugger, insecure props) over `/proc` | Part 1: `BufferedReader` keyword filtering; Part 13: buffer scrubbing |
| `14_rasp_config_audit.cpp` | Audits TalsecConfig: build-time package constant, base64 SHA-256 cert pin, `prod`, `killOnBypass`, watcher mail | Part 6: `killOnBypass` / cert hash hooks |
| `15_jni_native_bridge.cpp` | JNI entry points (`nativeRunChecks`, `nativeCreateNonce`) + nonce generation for server attestation | Integration layer |
| `16_developer_options_detection.cpp` | Native props + USB gadget sysfs developer/ADB indicators | Part 2: `Settings` developer/ADB hooks |
| `17_package_visibility_audit.cpp` | Cross-check `/data/app` disk entries against PackageManager snapshot + installer | Part 10: `PackageManager` hiding hooks |
| `18_native_property_integrity.cpp` | Compare native properties with raw `build.prop` files and `/proc/cmdline` | Parts 3 & 15: property spoofing |
| `19_vpn_interface_detection.cpp` | Parse `/proc/net/dev`, route tables and `if_inet6` for VPN/tunnel interfaces | Part 17: `NetworkInfo.isVpn` hook |
| `20_native_prologue_integrity.cpp` | Inspect sensitive libc symbol prologues for inline hook trampolines | Parts 13 & 19: libc/Debug hooks |
| `21_trust_store_integrity.cpp` | User CA directories, system CA count, writable-path TLS libraries in maps | Parts 9 & 12: SSL/ProviderInstaller hooks |
| `22_content_provider_visibility_audit.cpp` | HMA provider authority, `/proc` process and `/data/app` directory scan | Part 16: Hide My Applist bypass |
| `23_pairip_license_integrity.cpp` | Native audit of PairIP license state, installer check, freshness, cert pin | Part 7: `LicenseClient` hooks |
| `24_crashlytics_telemetry_integrity.cpp` | Compare Crashlytics environment telemetry with native root/emulator/debug truth | Part 8: `CommonUtils` hooks |
| `25_screen_capture_guard.cpp` | Display security policy audit (`FLAG_SECURE`, MediaProjection, overlays) | Part 18: `createScreenCaptureIntent` hook |

## Frida hook scripts

Every `.cpp` in this folder has a matching standalone Frida script in
[`hooks/`](hooks/), using the same numeric prefix and base name, e.g.
`04_thread_detection.cpp` -> `hooks/04_thread_detection.js`.

Load one or more together with `main.js`:

```bash
frida -H 127.0.0.1:9999 -f <package> --no-pause \
  -l main.js \
  -l defender/hooks/04_thread_detection.js \
  -l defender/hooks/07_debugger_detection.js \
  -l defender/hooks/20_native_prologue_integrity.js
```

The hooks cover both the Java APIs and the native syscall/proc paths used by the
corresponding defender checks. `main.js` itself is not modified by these files.

## Build notes

### Android NDK (CMake)

Each `.cpp` exposes a function in `namespace defender`; there is no `main`
unless you enable the optional demo entry point.

```cmake
cmake_minimum_required(VERSION 3.22)
project(defender_checks CXX)

add_library(defender_checks SHARED
    defender/01_frida_port_detection.cpp
    defender/02_process_detection.cpp
    defender/03_memory_map_integrity.cpp
    defender/04_thread_detection.cpp
    defender/05_file_and_root_detection.cpp
    defender/06_emulator_detection.cpp
    defender/07_debugger_detection.cpp
    defender/08_hook_integrity_detection.cpp
    defender/09_tls_pinning.cpp
    defender/10_runtime_self_protection.cpp
    defender/11_talsec_freerasp_architecture.cpp
    defender/12_freerasp_framework_bridges.cpp
    defender/13_rasp_keyword_artifact_detection.cpp
    defender/14_rasp_config_audit.cpp
    defender/15_jni_native_bridge.cpp
)

target_include_directories(defender_checks PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/defender)
target_compile_features(defender_checks PRIVATE cxx_std_17)
target_link_libraries(defender_checks PRIVATE log)

# Optional: enable native OpenSSL pinning (file 09)
# target_compile_definitions(defender_checks PRIVATE DEFENDER_HAVE_OPENSSL)
# target_link_libraries(defender_checks PRIVATE crypto ssl)
```

Add a small JNI wrapper that calls `defender::run_all_checks()` and returns
`report_to_json(report)` to Kotlin/Java, but keep the **final trust decision
and the attestation signing on your backend**.

### Desktop/Linux smoke test

```bash
g++ -std=c++17 -I defender \
    defender/01_frida_port_detection.cpp \
    defender/02_process_detection.cpp \
    defender/03_memory_map_integrity.cpp \
    defender/04_thread_detection.cpp \
    defender/05_file_and_root_detection.cpp \
    defender/06_emulator_detection.cpp \
    defender/07_debugger_detection.cpp \
    defender/08_hook_integrity_detection.cpp \
    defender/09_tls_pinning.cpp \
    defender/10_runtime_self_protection.cpp \
    defender/11_talsec_freerasp_architecture.cpp \
    defender/12_freerasp_framework_bridges.cpp \
    defender/13_rasp_keyword_artifact_detection.cpp \
    defender/14_rasp_config_audit.cpp \
    defender/15_jni_native_bridge.cpp \
    -DDEFENDER_DEMO_MAIN -o defender_demo
./defender_demo
```

On desktop Linux most Android-specific paths are absent, so checks return
mostly clean results; the demo mainly verifies compilation and JSON output.
For OpenSSL pinning add `-DDEFENDER_HAVE_OPENSSL -lcrypto`.

## Core defensive principles

1. **Kernel state beats API hooks.** Read `/proc` and `/sys` via direct
   syscalls, not through the libc/Java calls a bypass script overwrites.
2. **Use multiple independent signals.** One property, file, or thread name
   can be spoofed; combine them into a score with false-positive thresholds.
3. **Cross-check layers.** Java-side checks can be hooked; native checks can
   be patched; only a server-side verdict is outside the attacker's process.
4. **Never trust client-only gates.** Verify Play Integrity / hardware key
   attestation with a fresh nonce on your server; treat on-device checks as
   telemetry and risk signals.
5. **Native TLS pinning + server-side controls.** Java pinning is easy to
   hook; use native SPKI pins (file 09), short-lived tokens, mTLS for
   high-value APIs, and Certificate Transparency monitoring.
6. **Randomize and split checks.** Avoid a single `isHooked` boolean at
   startup; run checks with jitter and across threads/native/Java/server.
7. **Measure false positives.** Emulators, rooted power-user devices, and
   crash reporters are legitimate in some contexts. Score and escalate, do
   not blindly crash the app.
8. **Handle failures closed for high-value features only.** If `/proc` or
   `/proc/net` is unreadable, record the telemetry gap instead of assuming
   the device is clean or malicious.

## Limitations

These examples are educational reference implementations, not a certified
RASP product. They intentionally avoid including VM-obfuscation, packers, or
anti-tamper tricks, and they cannot stop a determined attacker with full
control of the device. Real defense-in-depth requires server-side
authorization and threat modeling.
