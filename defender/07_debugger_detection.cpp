// 07_debugger_detection.cpp
//
// DEFENDER PERSPECTIVE: Debugger / tracer detection.
//
// What the bypass script does (see main.js Parts 1 and 4):
//   - Hooks android.os.Debug.isDebuggerConnected() and VMDebug equivalents,
//     returning false.
//   - Hooks BufferedReader.readLine() to rewrite "TracerPid:" lines to 0.
//
// Why that bypass is limited:
//   - It patches Java debug APIs and a Java reader. Native code reading
//     /proc/self/status via direct syscalls still sees TracerPid != 0.
//   - A tracing parent (ptrace, Frida server attach, LLDB) also leaves traces
//     in every thread's status file, not just the main thread.
//
// How a defender detects it:
//   - Read /proc/self/status and every /proc/self/task/<tid>/status with raw
//     syscalls and check TracerPid.
//   - Optionally probe ptrace availability (see comment below) or check
//     JDWP-related state in higher layers.
//
// Important:
//   - Anti-debugging is not a security boundary; a determined attacker can
//     hide it. Use it as one signal plus server-side attestation.
//   - Do not call ptrace(PTRACE_TRACEME) carelessly in production: it can
//     interfere with crash reporters, profilers, and legitimate debugging.

#include "defender_common.hpp"

#include <cstdlib>
#include <string>
#include <vector>

namespace defender {

namespace {

// Returns TracerPid from a /proc/.../status file, or -1 if unavailable.
long read_tracer_pid(const std::string& status_path) {
    std::string status;
    if (!read_file(status_path.c_str(), status, 64 * 1024)) return -1;
    for (const std::string& line : split_lines(status)) {
        if (line.rfind("TracerPid:", 0) == 0) {
            std::string value = line.substr(10);
            std::size_t i = 0;
            while (i < value.size() && (value[i] == ' ' || value[i] == '\t')) ++i;
            char* end = nullptr;
            long pid = std::strtol(value.c_str() + i, &end, 10);
            if (end != value.c_str() + i) return pid;
        }
    }
    return -1;
}

}  // namespace

CheckResult detect_debugger_artifacts() {
    std::string hits;
    int hit_count = 0;

    // 1. Main process status.
    const long main_tracer = read_tracer_pid("/proc/self/status");
    if (main_tracer > 0) {
        ++hit_count;
        hits += "main:TracerPid=" + std::to_string(main_tracer);
    }

    // 2. Per-thread status files catch tracers attached to a worker thread.
    const auto tids = list_numeric_dir("/proc/self/task");
    for (const std::string& tid : tids) {
        const long tracer = read_tracer_pid("/proc/self/task/" + tid + "/status");
        if (tracer > 0 && main_tracer != tracer) {
            ++hit_count;
            if (hit_count <= 6) {
                if (!hits.empty()) hits += "; ";
                hits += "tid=" + tid + " TracerPid=" + std::to_string(tracer);
            }
        }
    }

    // 3. Additional signal: ptrace attach permission. A debugger already
    //    attached usually makes PTRACE_TRACEME fail with EPERM. In production
    //    this is often done in a short-lived forked child to avoid leaving the
    //    main process marked as traceable by its parent.
    //
    //    if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == -1 && errno == EPERM)
    //        -> already traced (hit).
    //    This example intentionally uses /proc only to avoid side effects.

    if (hit_count > 0) {
        detail::log_impl("debugger indicators: %s", hits.c_str());
        return hit_result("debugger_artifacts", Severity::High,
                          "tracer attached: " + hits);
    }

    return clean_result("debugger_artifacts",
                        "TracerPid=0 in main process and " +
                            std::to_string(tids.size()) + " thread(s)");
}

}  // namespace defender
