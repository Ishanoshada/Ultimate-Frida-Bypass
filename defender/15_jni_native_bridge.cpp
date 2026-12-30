// 15_jni_native_bridge.cpp
//
// DEFENDER PERSPECTIVE: Wiring the native checks into an Android app without
// giving a Frida script a single Java boolean to patch.
//
// JNI surface (Android only, guarded by __ANDROID__):
//   Java_com_example_defender_NativeDefender_nativeRunChecks(JNIEnv*, jobject)
//       -> returns JSON string from defender::run_all_checks()
//   Java_com_example_defender_NativeDefender_nativeCreateNonce(JNIEnv*, jobject, jint)
//       -> returns hex nonce for server attestation (getrandom / /dev/urandom)
//
// Example Kotlin side:
//   package com.example.defender
//   object NativeDefender {
//       init { System.loadLibrary("defender_checks") }
//       external fun nativeRunChecks(): String
//       external fun nativeCreateNonce(bytes: Int): String
//   }
//
// Hardening notes:
//   - Keep the native library name/symbols un-obfuscated only if you accept
//     that attackers can find them; for high-value apps, strip symbols,
//     enable full RELRO, stack protector and control-flow integrity in NDK.
//   - Do NOT gate critical functionality on a single Java `isDeviceTrusted()`
//     method. That method can be replaced by a hook. Instead:
//       1. Collect native JSON + nonce.
//       2. Send to your server with Play Integrity / hardware key attestation.
//       3. Server returns a short-lived signed verdict/token.
//       4. Native TLS stack pins the server certificate (file 09).
//   - Randomize check timing and split checks across threads; store expected
//     config values in native code, not only in Java Build fields.
//
// This file also compiles on desktop (without JNI) so the smoke test in
// README.md still links all translation units.

#include "defender_common.hpp"

#include <cstdint>
#include <cstdio>
#include <random>
#include <string>

#if defined(__ANDROID__)
#include <jni.h>
#endif

namespace defender {

// Defined in 10_runtime_self_protection.cpp.
AttestationReport run_all_checks();
std::string report_to_json(const AttestationReport& report);

// Generate a cryptographically strong random nonce, returned as lowercase hex.
// Uses getrandom(2) via direct syscall on Linux/Android, /dev/urandom as a
// fallback, and std::random_device on non-Linux desktop smoke builds.
std::string create_attestation_nonce_hex(std::size_t byte_count) {
    if (byte_count == 0) byte_count = 16;
    if (byte_count > 64) byte_count = 64;

    std::string bytes(byte_count, '\0');
    bool filled = false;

#if !defined(_WIN32) && defined(SYS_getrandom)
    std::size_t done = 0;
    while (done < byte_count) {
        const long n = static_cast<long>(::syscall(
            SYS_getrandom, &bytes[done], byte_count - done, 0));
        if (n <= 0) break;
        done += static_cast<std::size_t>(n);
    }
    filled = (done == byte_count);
#endif

#if !defined(_WIN32)
    if (!filled) {
        std::string raw;
        if (read_file("/dev/urandom", raw, byte_count)) {
            if (raw.size() >= byte_count) {
                bytes.assign(raw.begin(), raw.begin() + static_cast<long>(byte_count));
                filled = true;
            }
        }
    }
#endif

    if (!filled) {
        std::random_device rd;
        for (std::size_t i = 0; i < byte_count; ++i) {
            bytes[i] = static_cast<char>(rd() & 0xFF);
        }
    }

    static const char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(byte_count * 2);
    for (unsigned char c : bytes) {
        hex.push_back(kHex[(c >> 4) & 0x0F]);
        hex.push_back(kHex[c & 0x0F]);
    }
    return hex;
}

// Convenience C++ entry point (also usable from your own JNI wrapper).
std::string build_native_attestation_payload() {
    const AttestationReport report = run_all_checks();
    std::string payload = "{\"nonce\":\"";
    payload += create_attestation_nonce_hex(16);
    payload += "\",\"report\":";
    payload += report_to_json(report);
    payload += "}";
    return payload;
}

}  // namespace defender

#if defined(__ANDROID__)
extern "C" JNIEXPORT jstring JNICALL
Java_com_example_defender_NativeDefender_nativeRunChecks(JNIEnv* env, jobject /*thiz*/) {
    const std::string payload = defender::build_native_attestation_payload();
    return env->NewStringUTF(payload.c_str());
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_defender_NativeDefender_nativeCreateNonce(JNIEnv* env, jobject /*thiz*/,
                                                           jint byte_count) {
    const std::string nonce = defender::create_attestation_nonce_hex(
        byte_count > 0 ? static_cast<std::size_t>(byte_count) : 16);
    return env->NewStringUTF(nonce.c_str());
}
#endif
