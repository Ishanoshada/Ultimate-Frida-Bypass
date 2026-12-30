// defender_common.hpp
// Shared helpers for the defender-side C++ detection examples.
//
// Design note (defender perspective):
// Most bypass scripts work by hooking libc / Java APIs inside the target
// process (open/read/fgets, BufferedReader.readLine, File.exists, ...).
// A defender should therefore:
//   1. Read kernel-owned state (/proc, /sys) through direct syscalls where possible.
//   2. Use several independent signals and cross-check them.
//   3. Treat every on-device check as best-effort and pair it with a
//      server-side verdict (Play Integrity, hardware-backed key attestation, TLS pinning).
//
// These helpers are intentionally small and dependency-free so every .cpp file
// can be read on its own. For production use, prefer inline-assembly syscall
// wrappers or a small hardened native library with seccomp-bpf, because the
// libc `syscall()` function itself can still be hooked.

#pragma once

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <sys/syscall.h>
#endif
#include <sys/types.h>
#include <unistd.h>

#if defined(__ANDROID__)
#include <android/log.h>
#include <sys/system_properties.h>
#endif

namespace defender {

enum class Severity { Info = 0, Low = 1, Medium = 2, High = 3, Critical = 4 };

struct CheckResult {
    std::string id;
    bool detected = false;
    Severity severity = Severity::Info;
    std::string detail;
};

inline const char* severity_name(Severity s) {
    switch (s) {
        case Severity::Info: return "info";
        case Severity::Low: return "low";
        case Severity::Medium: return "medium";
        case Severity::High: return "high";
        case Severity::Critical: return "critical";
    }
    return "unknown";
}

inline CheckResult clean_result(std::string id, std::string detail = "") {
    CheckResult r;
    r.id = std::move(id);
    r.detected = false;
    r.severity = Severity::Info;
    r.detail = std::move(detail);
    return r;
}

inline CheckResult hit_result(std::string id, Severity sev, std::string detail) {
    CheckResult r;
    r.id = std::move(id);
    r.detected = true;
    r.severity = sev;
    r.detail = std::move(detail);
    return r;
}

// Aggregated result produced by 10_runtime_self_protection.cpp and consumed
// by 15_jni_native_bridge.cpp.
struct AttestationReport {
    std::vector<CheckResult> results;
    int risk_score = 0;
    Severity max_severity = Severity::Info;
    long long timestamp_ms = 0;
};

namespace detail {

template <typename... Args>
inline void log_impl(const char* fmt, Args... args) {
    char buf[1024];
    std::snprintf(buf, sizeof(buf), fmt, args...);
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "DefenderCpp", "%s", buf);
#else
    std::fprintf(stderr, "[DefenderCpp] %s\n", buf);
#endif
}

}  // namespace detail

// ---------------------------------------------------------------------------
// Raw-ish file access
// ---------------------------------------------------------------------------

// Open a file read-only using a direct syscall so libc open/openat hooks
// (the technique used by many bypass scripts) do not intercept the call.
inline long raw_open_readonly(const char* path) {
#if defined(_WIN32)
    return ::open(path, O_RDONLY);
#else
    const int flags = O_RDONLY | O_CLOEXEC;
#if defined(SYS_openat)
    return ::syscall(SYS_openat, AT_FDCWD, path, flags, 0);
#elif defined(SYS_open)
    return ::syscall(SYS_open, path, flags, 0);
#else
    return ::open(path, flags);
#endif
#endif
}

inline ssize_t raw_read(int fd, void* buf, size_t count) {
#if defined(_WIN32)
    return ::read(fd, buf, count);
#elif defined(SYS_read)
    return static_cast<ssize_t>(::syscall(SYS_read, fd, buf, count));
#else
    return ::read(fd, buf, count);
#endif
}

inline int raw_close(int fd) {
#if defined(_WIN32)
    return ::close(fd);
#elif defined(SYS_close)
    return static_cast<int>(::syscall(SYS_close, fd));
#else
    return ::close(fd);
#endif
}

inline bool raw_path_exists(const char* path) {
#if defined(_WIN32)
    struct stat st {};
    return ::stat(path, &st) == 0;
#elif defined(SYS_faccessat)
    return ::syscall(SYS_faccessat, AT_FDCWD, path, F_OK, 0) == 0;
#elif defined(SYS_faccessat2)
    return ::syscall(SYS_faccessat2, AT_FDCWD, path, F_OK, 0) == 0;
#else
    struct stat st {};
    return ::stat(path, &st) == 0;
#endif
}

inline bool read_file(const char* path, std::string& out, size_t max_bytes = 1024 * 1024) {
    out.clear();
    const long fd = raw_open_readonly(path);
    if (fd < 0) return false;

    char buf[4096];
    while (out.size() < max_bytes) {
        const size_t remaining = max_bytes - out.size();
        const size_t want = remaining < sizeof(buf) ? remaining : sizeof(buf);
        const ssize_t n = raw_read(static_cast<int>(fd), buf, want);
        if (n < 0) {
            if (errno == EINTR) continue;
            raw_close(static_cast<int>(fd));
            return false;
        }
        if (n == 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    raw_close(static_cast<int>(fd));
    return true;
}

// ---------------------------------------------------------------------------
// String helpers
// ---------------------------------------------------------------------------

inline std::string to_lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

inline bool contains_case_insensitive(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) return true;
    return to_lower(haystack).find(to_lower(needle)) != std::string::npos;
}

inline std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> lines;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(pos, end - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) lines.push_back(std::move(line));
        pos = end + 1;
    }
    return lines;
}

inline std::vector<std::string> split_ws(const std::string& line) {
    std::vector<std::string> parts;
    std::size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
        if (i >= line.size()) break;
        std::size_t start = i;
        while (i < line.size() && line[i] != ' ' && line[i] != '\t') ++i;
        parts.push_back(line.substr(start, i - start));
    }
    return parts;
}

inline bool is_numeric_name(const char* name) {
    if (!name || !*name) return false;
    for (const char* p = name; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
    }
    return true;
}

// Enumerate numeric entries of /proc or /proc/self/task.
inline std::vector<std::string> list_numeric_dir(const char* dir_path) {
    std::vector<std::string> entries;
    DIR* dir = ::opendir(dir_path);
    if (!dir) return entries;
    while (struct dirent* ent = ::readdir(dir)) {
        if (is_numeric_name(ent->d_name)) entries.emplace_back(ent->d_name);
    }
    ::closedir(dir);
    return entries;
}

// Read one Android system property. Returns an empty string on non-Android.
inline std::string android_property(const char* key) {
#if defined(__ANDROID__)
    char value[PROP_VALUE_MAX] = {0};
    __system_property_get(key, value);
    return std::string(value);
#else
    (void)key;
    return {};
#endif
}

}  // namespace defender
