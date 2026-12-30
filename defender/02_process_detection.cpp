// 02_process_detection.cpp
//
// DEFENDER PERSPECTIVE: Detecting injected instrumentation processes.
//
// What the bypass script does (see main.js Part 1):
//   - Hooks java.io.BufferedReader.readLine() and drops lines containing
//     "frida", "27042", "gmain", "gum-js", "linjector", etc.
//   - This only affects Java code inside the target process that parses
//     command output.
//
// How a defender detects it anyway:
//   - Enumerate /proc/<pid>/cmdline and /proc/<pid>/comm directly with raw
//     syscalls. The kernel exposes every process; a Java hook cannot edit it.
//   - Match known instrumentation names (frida-server, linjector, re.frida).
//   - Prefer checking executable path, UID, and parent process to reduce
//     false positives from apps whose package name contains "frida".
//
// Limitations:
//   - Server/file names can be changed by the attacker. Detect behavior via
//     memory maps, threads, and port checks as well.
//   - Modern Frida Gadget runs inside the app process, so there is no separate
//     process to see.
//   - Some custom ROMs restrict /proc visibility; handle failures gracefully.

#include "defender_common.hpp"

#include <string>
#include <vector>

namespace defender {

namespace {

const char* const kSuspiciousProcessKeywords[] = {
    "frida-server", "frida_server", "re.frida.server", "frida-agent",
    "linjector", "gum-js-loop", "gmain", "gdbus",
};

std::string read_proc_cmdline(const std::string& pid) {
    std::string raw;
    if (!read_file(("/proc/" + pid + "/cmdline").c_str(), raw, 4096)) return {};
    // cmdline uses NUL separators; make it printable.
    for (char& c : raw) {
        if (c == '\0') c = ' ';
    }
    while (!raw.empty() && raw.back() == ' ') raw.pop_back();
    return raw;
}

// /proc/<pid>/comm is limited to 15 chars, but catches frida-server when
// cmdline is unreadable.
std::string read_proc_comm(const std::string& pid) {
    std::string name;
    read_file(("/proc/" + pid + "/comm").c_str(), name, 256);
    while (!name.empty() && (name.back() == '\n' || name.back() == '\r')) name.pop_back();
    return name;
}

bool is_suspicious(const std::string& cmdline, const std::string& comm) {
    const std::string combined = cmdline + " " + comm;
    for (const char* kw : kSuspiciousProcessKeywords) {
        if (contains_case_insensitive(combined, kw)) return true;
    }
    return false;
}

}  // namespace

CheckResult detect_suspicious_processes() {
    const auto pids = list_numeric_dir("/proc");
    if (pids.empty()) {
        return clean_result("suspicious_processes", "could not enumerate /proc");
    }

    std::string hits;
    int hit_count = 0;
    const std::string self_pid = std::to_string(::getpid());

    for (const std::string& pid : pids) {
        if (pid == self_pid) continue;

        const std::string cmd = read_proc_cmdline(pid);
        const std::string comm = read_proc_comm(pid);
        if (cmd.empty() && comm.empty()) continue;  // process vanished

        if (is_suspicious(cmd, comm)) {
            ++hit_count;
            if (hit_count <= 5) {
                if (!hits.empty()) hits += "; ";
                hits += "pid=" + pid + " comm=" + comm + " cmd=" + cmd;
            }
        }
    }

    if (hit_count > 0) {
        detail::log_impl("suspicious processes found: %d (%s)", hit_count, hits.c_str());
        return hit_result("suspicious_processes", Severity::Critical,
                          std::to_string(hit_count) + " suspicious process(es): " + hits);
    }

    return clean_result("suspicious_processes",
                        "scanned " + std::to_string(pids.size()) + " processes");
}

}  // namespace defender
