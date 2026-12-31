// 21_trust_store_integrity.cpp
//
// DEFENDER PERSPECTIVE: System/user trust store and TLS provider integrity.
//
// What main.js does (Parts 9 and 12):
//   - Replaces X509TrustManager via SSLContext.init() and hooks OkHttp/WebView.
//   - Hooks ProviderInstaller.installIfNeeded/Async to pretend GMS security
//     provider installation succeeded.
//
// Why that bypass is limited:
//   - Java trust-manager hooks do not remove user-added CAs from /data/misc,
//     and do not change system CA files or loaded native TLS libraries.
//   - Native pinning (file 09) and server-side pinning remain outside Java.
//
// How a defender detects it:
//   - Check for user-added CA directories with raw faccessat.
//   - Count system CA anchors under /system/etc/security/cacerts.
//   - Inspect /proc/self/maps for TLS/crypto libraries loaded from writable
//     locations (/data/local/tmp, /data/data, /data/user, memfd).
//
// Limitations:
//   - Some managed devices legitimately install user CAs; policy decision.
//   - Modern Android isolates per-app trust stores; combine with native
//     pinning + server-side attestation.

#include "defender_common.hpp"

#include <string>
#include <vector>

#include <dirent.h>

namespace defender {

namespace {

int count_dir_entries(const char* path) {
    DIR* dir = ::opendir(path);
    if (!dir) return -1;
    int count = 0;
    while (struct dirent* ent = ::readdir(dir)) {
        if (!ent->d_name || ent->d_name[0] == '.') continue;
        ++count;
    }
    ::closedir(dir);
    return count;
}

bool is_writable_location(const std::string& low) {
    return low.rfind("/data/local/tmp/", 0) == 0 ||
           low.rfind("/data/data/", 0) == 0 ||
           low.rfind("/data/user/", 0) == 0 ||
           low.rfind("/memfd:", 0) == 0 ||
           low.rfind("memfd:", 0) == 0;
}

}  // namespace

CheckResult detect_trust_store_integrity() {
    std::string hits;
    int score = 0;

    const char* const user_ca_dirs[] = {
        "/data/misc/user/0/cacerts-added",
        "/data/misc/keychain/cacerts-added",
    };
    for (const char* path : user_ca_dirs) {
        if (raw_path_exists(path)) {
            if (!hits.empty()) hits += "; ";
            hits += std::string("user_ca_dir:") + path;
            score += 3;
        }
    }

    const char* const system_ca_dirs[] = {
        "/system/etc/security/cacerts",
        "/apex/com.android.conscrypt/cacerts",
        "/apex/com.android.conscrypt/cacerts/",
        "/system/etc/security/cacerts/",
    };
    int total_system_cas = 0;
    for (const char* path : system_ca_dirs) {
        int n = count_dir_entries(path);
        if (n > 0) total_system_cas += n;
    }
    if (total_system_cas == 0) {
        if (!hits.empty()) hits += "; ";
        hits += "system_ca_store_unreadable_or_empty";
        // Not a hit by itself; record as telemetry gap.
    }

    // Inspect loaded TLS/crypto libraries from writable paths.
    std::string maps;
    if (read_file("/proc/self/maps", maps, 2 * 1024 * 1024)) {
        std::string seen;
        for (const std::string& line : split_lines(maps)) {
            const auto cols = split_ws(line);
            if (cols.size() < 6) continue;
            // Path begins at field 6 (index 5); re-parse as the rest of the line
            // to preserve spaces.
            std::size_t pos = 0;
            for (int i = 0; i < 5 && pos < line.size(); ++i) {
                while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
                while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') ++pos;
            }
            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
            if (pos >= line.size()) continue;
            const std::string path = line.substr(pos);
            const std::string low = to_lower(path);
            if (!is_writable_location(low)) continue;
            if (low.find("ssl") == std::string::npos &&
                low.find("crypto") == std::string::npos &&
                low.find("conscrypt") == std::string::npos &&
                low.find("boringssl") == std::string::npos &&
                low.find("mitm") == std::string::npos) {
                continue;
            }
            if (seen.find(path) == std::string::npos) {
                if (!seen.empty()) seen += " | ";
                seen += path;
                if (!hits.empty()) hits += "; ";
                hits += "writable_tls_lib:" + path;
                score += 3;
            }
        }
    }

    if (score >= 3) {
        detail::log_impl("trust store integrity indicators: %s", hits.c_str());
        return hit_result("trust_store_integrity",
                          score >= 6 ? Severity::High : Severity::Medium,
                          "trust/TLS indicators score=" + std::to_string(score) +
                              ": " + hits);
    }

    return clean_result("trust_store_integrity",
                        "system CAs=" + std::to_string(total_system_cas) +
                            "; no user CA dirs or writable TLS libraries" +
                            (hits.empty() ? "" : " (" + hits + ")"));
}

}  // namespace defender
