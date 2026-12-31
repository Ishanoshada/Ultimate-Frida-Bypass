// 17_package_visibility_audit.cpp
//
// DEFENDER PERSPECTIVE: Detecting hidden root/security packages and spoofed
// installer source.
//
// What main.js does (Part 10):
//   - Hooks ApplicationPackageManager.getPackageInfo to throw
//     NameNotFoundException for a hardcoded list of root/security packages.
//   - Hooks getInstallerPackageName to always return com.android.vending.
//
// Why that bypass is limited:
//   - It only changes what Java PackageManager returns inside the process.
//   - /data/app entries are kernel/filesystem state; if readable, package
//     manager results can be cross-checked against the app directory.
//   - The installer check itself is only a signal; server-side Play Integrity
//     / app signing verification is stronger.
//
// How a defender detects it:
//   - Scan /data/app directory names for known root/security keywords and
//     compare with the package list reported by PackageManager.
//   - Flag when a root/security package appears on disk but is absent from the
//     Java snapshot (classic package-hiding hook symptom).
//   - Flag untrusted installer sources and missing installer data as a
//     secondary signal.
//
// Limitations:
//   - Modern Android SELinux policies often prevent apps from reading
//     /data/app; handle failure gracefully.
//   - App-data /proc visibility differs by OEM; use as one signal.

#include "defender_common.hpp"

#include <algorithm>
#include <string>
#include <vector>

#include <dirent.h>

namespace defender {

struct PackageVisibilityInput {
    std::vector<std::string> installed_packages;  // from PackageManager
    std::string installer_package;                // from getInstallerPackageName
    bool package_snapshot_complete = true;
};

namespace {

const char* const kSuspiciousPackageKeywords[] = {
    "magisk", "kernelsu", "apatch", "supersu", "superuser", "rootbeer",
    "rootcheck", "rootcloak", "kingroot", "framaroot", "xposed", "lsposed",
    "edxposed", "frida", "hidemyapplist", "hma_oss", "shamiko",
};

bool suspicious_name(const std::string& name) {
    const std::string low = to_lower(name);
    for (const char* kw : kSuspiciousPackageKeywords) {
        if (low.find(kw) != std::string::npos) return true;
    }
    return false;
}

std::vector<std::string> list_dir_names(const char* dir_path) {
    std::vector<std::string> entries;
    DIR* dir = ::opendir(dir_path);
    if (!dir) return entries;
    while (struct dirent* ent = ::readdir(dir)) {
        if (!ent->d_name || ent->d_name[0] == '.') continue;
        entries.emplace_back(ent->d_name);
    }
    ::closedir(dir);
    return entries;
}

bool snapshot_has_package(const std::vector<std::string>& packages,
                          const std::string& package_prefix) {
    for (const std::string& p : packages) {
        if (p == package_prefix) return true;
        if (p.size() > package_prefix.size() &&
            p.compare(0, package_prefix.size(), package_prefix) == 0) {
            return true;
        }
    }
    return false;
}

}  // namespace

CheckResult audit_package_visibility(const PackageVisibilityInput& in) {
    std::string hits;
    int score = 0;

    // 1. Suspicious packages reported by PackageManager (should have been hidden).
    for (const std::string& pkg : in.installed_packages) {
        if (suspicious_name(pkg)) {
            if (!hits.empty()) hits += "; ";
            hits += "visible:" + pkg;
            score += 2;
        }
    }

    // 2. Filesystem /data/app scan. A suspicious disk entry missing from the
    //    Java snapshot is a strong package-hiding hook indicator.
    const std::vector<std::string> app_dirs = list_dir_names("/data/app");
    int disk_hits = 0;
    for (const std::string& entry : app_dirs) {
        if (!suspicious_name(entry)) continue;
        std::string matched;
        // Directory names look like "~~hash==/com.example.pkg-..." or
        // "com.example.pkg-..." depending on Android version.
        std::size_t slash = entry.rfind('/');
        if (slash != std::string::npos) {
            std::string pkg_part = entry.substr(0, slash);
            matched = pkg_part;
        } else {
            matched = entry;
        }
        bool visible = snapshot_has_package(in.installed_packages, matched) ||
                       snapshot_has_package(in.installed_packages, entry);
        if (!visible) {
            if (disk_hits < 5) {
                if (!hits.empty()) hits += "; ";
                hits += "hidden_from_pm:" + entry;
            }
            ++disk_hits;
            score += 3;
        }
    }

    // 3. Installer source check.
    if (!in.installer_package.empty()) {
        const std::string installers[] = {
            "com.android.vending", "com.google.android.packageinstaller",
            "com.android.packageinstaller", "com.samsung.android.galaxyappstore",
        };
        bool known = false;
        for (const std::string& ok : installers) {
            if (in.installer_package == ok) { known = true; break; }
        }
        if (!known) {
            if (!hits.empty()) hits += "; ";
            hits += "installer=" + in.installer_package;
            score += 1;
        }
    }

    if (!in.package_snapshot_complete) {
        if (!hits.empty()) hits += "; ";
        hits += "snapshot_incomplete";
        score += 1;
    }

    if (disk_hits > 0) {
        detail::log_impl("package hiding indicators: %s", hits.c_str());
        return hit_result("package_visibility", Severity::High,
                          std::to_string(disk_hits) +
                              " hidden/root package indicator(s): " + hits);
    }
    if (score >= 3) {
        return hit_result("package_visibility", Severity::Medium,
                          "package/installer indicators score=" + std::to_string(score) +
                              ": " + hits);
    }
    if (score > 0) {
        return clean_result("package_visibility",
                            "weak package indicators: " + hits);
    }
    return clean_result("package_visibility",
                        "scanned " + std::to_string(app_dirs.size()) +
                            " /data/app entries; package snapshot clean");
}

}  // namespace defender
