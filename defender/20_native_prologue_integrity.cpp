// 20_native_prologue_integrity.cpp
//
// DEFENDER PERSPECTIVE: Detecting inline hooks on sensitive libc functions by
// inspecting their machine-code prologues.
//
// What main.js does (Parts 13 and 19):
//   - Uses Interceptor.attach() on openat/open/open64/fopen/fgets/read/connect
//     and android.os.Debug methods to rewrite detection results.
//   - Frida Interceptor patches function prologues with trampolines / jumps.
//
// Why that bypass is limited:
//   - The patched bytes remain in memory; a native integrity check can inspect
//     the first instructions of security-relevant exported functions.
//   - However an advanced attacker can patch the checker too; combine with
//     split checks and server attestation.
//
// How a defender detects it:
//   - Resolve sensitive symbols (open, openat, read, fgets, connect,
//     __system_property_get, syscall), read their first bytes, and flag
//     typical trampoline patterns (ARM64 B/BR/LDR-literal+BR, ARM32 B/ldr pc,
//     x86 jmp rel32 / jmp [rip+], int3 breakpoints).
//
// Limitations:
//   - Some legitimately exported functions may start with a branch veneer;
//     treat as a strong signal with corroboration rather than proof.

#include "defender_common.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#if defined(__linux__) || defined(__ANDROID__)
#include <dlfcn.h>
#endif

namespace defender {

namespace {

const char* const kSensitiveSymbols[] = {
    "open", "open64", "openat", "read", "pread64", "fgets",
    "connect", "fopen", "__system_property_get", "syscall",
};

struct SymbolProbe {
    const char* name;
    const unsigned char* bytes;
    int length;
};

bool is_suspicious_arm64(const unsigned char* b) {
    uint32_t w[4];
    for (int i = 0; i < 4; ++i) {
        w[i] = static_cast<uint32_t>(b[i * 4]) |
               (static_cast<uint32_t>(b[i * 4 + 1]) << 8) |
               (static_cast<uint32_t>(b[i * 4 + 2]) << 16) |
               (static_cast<uint32_t>(b[i * 4 + 3]) << 24);
    }
    // Unconditional B: 000101 imm26
    if ((w[0] & 0xFC000000u) == 0x14000000u) return true;
    // BR Xn / BRK inserted at entry
    if ((w[0] & 0xFFFFFC1Fu) == 0xD61F0000u) return true;
    if (w[0] == 0xD4200000u) return true;
    // Frida-style LDR Xt, #8 followed by BR Xt in first few instructions.
    for (int i = 0; i < 3; ++i) {
        if ((w[i] & 0xFFFFFC1Fu) == 0xD61F0000u) return true;
        if ((w[i] & 0xFF00001Fu) == 0x58000000u && i + 1 < 4 &&
            (w[i + 1] & 0xFFFFFC1Fu) == 0xD61F0000u) {
            return true;
        }
    }
    return false;
}

bool is_suspicious_arm32(const unsigned char* b) {
    uint32_t w0 = static_cast<uint32_t>(b[0]) |
                  (static_cast<uint32_t>(b[1]) << 8) |
                  (static_cast<uint32_t>(b[2]) << 16) |
                  (static_cast<uint32_t>(b[3]) << 24);
    // B <imm24>
    if ((w0 & 0x0E000000u) == 0x0A000000u) return true;
    // LDR PC, [PC, #-4]
    if (w0 == 0xE51FF004u) return true;
    // BKPT
    if ((w0 & 0xFFF000F0u) == 0xE1200070u) return true;
    return false;
}

bool is_suspicious_x86(const unsigned char* b) {
    // jmp rel32
    if (b[0] == 0xE9) return true;
    // jmp [rip+disp32] (FF 25) common Frida trampoline
    if (b[0] == 0xFF && b[1] == 0x25) return true;
    // int3
    if (b[0] == 0xCC) return true;
    // push imm + ret (0x68 ... 0xC3) common inline hook
    if (b[0] == 0x68 && b[5] == 0xC3) return true;
    return false;
}

bool suspicious_prologue(const unsigned char* b, int len) {
    if (!b || len < 16) return false;
#if defined(__aarch64__) || defined(__arm64__)
    return is_suspicious_arm64(b);
#elif defined(__arm__)
    return is_suspicious_arm32(b);
#elif defined(__x86_64__) || defined(__i386__) || defined(_M_X64) || defined(_M_IX86)
    return is_suspicious_x86(b);
#else
    (void)is_suspicious_arm64;
    (void)is_suspicious_arm32;
    (void)is_suspicious_x86;
    return false;
#endif
}

std::string hex_bytes(const unsigned char* b, int n) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    for (int i = 0; i < n; ++i) {
        if (i) out += ' ';
        out += kHex[(b[i] >> 4) & 0x0F];
        out += kHex[b[i] & 0x0F];
    }
    return out;
}

}  // namespace

CheckResult detect_hooked_prologues() {
#if defined(__linux__) || defined(__ANDROID__)
    std::string hits;
    int hit_count = 0;
    int resolved = 0;

    for (const char* sym : kSensitiveSymbols) {
        void* addr = ::dlsym(RTLD_DEFAULT, sym);
        if (!addr) continue;
        ++resolved;
        const unsigned char* bytes = static_cast<const unsigned char*>(addr);
        int len = 16;
        if (suspicious_prologue(bytes, len)) {
            ++hit_count;
            if (hit_count <= 8) {
                if (!hits.empty()) hits += "; ";
                hits += std::string(sym) + "[" + hex_bytes(bytes, 8) + "]";
            }
        }
    }

    if (hit_count > 0) {
        detail::log_impl("hooked prologue indicator(s): %s", hits.c_str());
        return hit_result("native_prologues", Severity::High,
                          std::to_string(hit_count) +
                              " sensitive libc symbol(s) have hook-like prologues: " + hits);
    }
    return clean_result("native_prologues",
                        "resolved " + std::to_string(resolved) +
                            " sensitive symbols; prologues look clean");
#else
    return clean_result("native_prologues", "not supported on this platform");
#endif
}

}  // namespace defender
