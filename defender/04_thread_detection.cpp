// 04_thread_detection.cpp
//
// DEFENDER PERSPECTIVE: Detecting native instrumentation threads.
//
// What the bypass script does (see main.js Part 14):
//   - Hooks one java.lang.Thread constructor and renames Java threads whose
//     names contain "gmain", "gdbus", "gum-js", "pool-frida", etc.
//
// Why that bypass is limited:
//   - Frida's runtime threads (gmain, gdbus, gum-js-loop, pool-frida) are
//     native pthreads created by the injected agent. They are not created via
//     the Java Thread constructor, so the Java hook does not rename them.
//   - The kernel exposes each thread's name under /proc/self/task/<tid>/comm
//     and /proc/self/task/<tid>/status (Name:).
//
// How a defender detects it:
//   - Enumerate /proc/self/task/<tid>/comm with raw syscalls and compare
//     against known instrumentation thread names.
//   - Cross-check Thread count / names with the memory-map check.
//
// Limitations:
//   - Attackers can call prctl(PR_SET_NAME) or hook prctl/read to rename
//     native threads too. Treat this as a signal, not proof.
//   - Ordinary libraries (e.g. GLib) may also create a thread named "gmain";
//     require multiple signals before blocking a user.

#include "defender_common.hpp"

#include <algorithm>
#include <string>
#include <vector>

namespace defender {

namespace {

struct ThreadName {
    std::string tid;
    std::string name;
};

std::string read_thread_comm(const std::string& tid) {
    std::string name;
    read_file(("/proc/self/task/" + tid + "/comm").c_str(), name, 256);
    while (!name.empty() && (name.back() == '\n' || name.back() == '\r')) name.pop_back();
    return name;
}

std::string read_thread_status_name(const std::string& tid) {
    std::string status;
    if (!read_file(("/proc/self/task/" + tid + "/status").c_str(), status, 64 * 1024)) {
        return {};
    }
    for (const std::string& line : split_lines(status)) {
        if (line.rfind("Name:", 0) == 0) {
            std::string value = line.substr(5);
            while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
                value.erase(value.begin());
            }
            return value;
        }
    }
    return {};
}

bool matches_instrumentation_thread(const std::string& name) {
    const std::string low = to_lower(name);
    // Exact/prefix matching avoids flagging unrelated names.
    static const char* const kNames[] = {
        "gmain", "gdbus", "gum-js-loop", "gum-js", "pool-frida",
        "linjector", "frida",
    };
    for (const char* candidate : kNames) {
        if (low == candidate || low.find(candidate) != std::string::npos) return true;
    }
    return false;
}

}  // namespace

CheckResult detect_suspicious_threads() {
    const auto tids = list_numeric_dir("/proc/self/task");
    if (tids.empty()) {
        return clean_result("suspicious_threads", "could not enumerate /proc/self/task");
    }

    std::string hits;
    int hit_count = 0;

    for (const std::string& tid : tids) {
        std::string name = read_thread_comm(tid);
        if (name.empty()) name = read_thread_status_name(tid);
        if (matches_instrumentation_thread(name)) {
            ++hit_count;
            if (hit_count <= 8) {
                if (!hits.empty()) hits += ", ";
                hits += "tid=" + tid + " name=" + name;
            }
        }
    }

    if (hit_count > 0) {
        detail::log_impl("suspicious thread names: %s", hits.c_str());
        return hit_result("suspicious_threads", Severity::High,
                          std::to_string(hit_count) +
                              " thread(s) match instrumentation names: " + hits);
    }

    return clean_result("suspicious_threads",
                        "scanned " + std::to_string(tids.size()) + " threads");
}

}  // namespace defender
