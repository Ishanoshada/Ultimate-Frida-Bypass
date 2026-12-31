// 22_content_provider_visibility_audit.cpp
//
// DEFENDER PERSPECTIVE: Detecting Hide My Applist (HMA) and content-provider
// filtering hooks.
//
// What main.js does (Part 16):
//   - Hooks ApplicationPackageManager.queryIntentContentProviders to filter
//     out providers whose authority contains com.tsng.hidemyapplist or
//     org.frknkrc44.hma_oss.
//
// Why that bypass is limited:
//   - It only affects one Java PackageManager method.
//   - HMA itself runs a process/package and registers providers visible through
//     kernel process tables and other PackageManager queries.
//
// How a defender detects it:
//   - Audit the provider authority snapshot for HMA keywords.
//   - Scan /proc/<pid>/cmdline and comm for HMA package/process names.
//   - Scan /data/app directory names when readable.
//
// Limitations:
//   - /proc visibility of other apps is restricted on modern Android; a
//     negative result is not proof of absence.
//   - Legitimate apps rarely install HMA; still verify with policy.

#include "defender_common.hpp"

#include <string>
#include <vector>

#include <dirent.h>

namespace defender {

struct ContentProviderAuditInput {
    std::vector<std::string> provider_authorities;  // from queryIntentContentProviders
};

namespace {

const char* const kHmaKeywords[] = {
    "hidemyapplist", "hma_oss", "com.tsng.hma", "org.frknkrc44.hma",
};

bool contains_hma_keyword(const std::string& text) {
    const std::string low = to_lower(text);
    for (const char* kw : kHmaKeywords) {
        if (low.find(kw) != std::string::npos) return true;
    }
    return false;
}

std::string read_proc_field(const std::string& path, bool nul_to_space) {
    std::string raw;
    if (!read_file(path.c_str(), raw, 4096)) return {};
    if (nul_to_space) {
        for (char& c : raw) if (c == '\0') c = ' ';
    }
    while (!raw.empty() && (raw.back() == '\n' || raw.back() == '\r' || raw.back() == ' ')) {
        raw.pop_back();
    }
    return raw;
}

}  // namespace

CheckResult audit_content_provider_visibility(const ContentProviderAuditInput& in) {
    std::string hits;
    int score = 0;

    // 1. Provider authority snapshot.
    for (const std::string& authority : in.provider_authorities) {
        if (contains_hma_keyword(authority)) {
            if (!hits.empty()) hits += "; ";
            hits += "provider:" + authority;
            score += 3;
        }
    }

    // 2. Process scan for HMA package names.
    const auto pids = list_numeric_dir("/proc");
    const std::string self_pid = std::to_string(::getpid());
    int proc_hits = 0;
    for (const std::string& pid : pids) {
        if (pid == self_pid) continue;
        const std::string cmd = read_proc_field("/proc/" + pid + "/cmdline", true);
        const std::string comm = read_proc_field("/proc/" + pid + "/comm", false);
        const std::string combined = cmd + " " + comm;
        if (combined.size() <= 1) continue;
        if (contains_hma_keyword(combined)) {
            ++proc_hits;
            if (proc_hits <= 3) {
                if (!hits.empty()) hits += "; ";
                hits += "proc:pid=" + pid + " " + comm;
            }
            score += 3;
        }
    }

    // 3. /data/app directory name scan (best effort).
    if (DIR* dir = ::opendir("/data/app")) {
        while (struct dirent* ent = ::readdir(dir)) {
            if (!ent->d_name || ent->d_name[0] == '.') continue;
            if (contains_hma_keyword(ent->d_name)) {
                if (!hits.empty()) hits += "; ";
                hits += std::string("data_app:") + ent->d_name;
                score += 3;
            }
        }
        ::closedir(dir);
    }

    if (score >= 3) {
        detail::log_impl("HMA/content-provider indicators: %s", hits.c_str());
        return hit_result("content_provider_visibility",
                          score >= 6 ? Severity::High : Severity::Medium,
                          "HMA/content-provider hiding indicators score=" +
                              std::to_string(score) + ": " + hits);
    }

    return clean_result("content_provider_visibility",
                        "audited " + std::to_string(in.provider_authorities.size()) +
                            " provider authority(ies); no HMA indicators");
}

}  // namespace defender
