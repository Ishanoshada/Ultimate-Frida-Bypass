// 24_crashlytics_telemetry_integrity.cpp
//
// DEFENDER PERSPECTIVE: Cross-checking Firebase Crashlytics environment
// telemetry against independent native ground truth.
//
// What main.js does (Part 8):
//   - Hooks Firebase CommonUtils.isRooted/isEmulator/isDebuggerAttached to
//     return false, and spoofs getDeviceModel/getDeviceId.
//
// Why that bypass is limited:
//   - It only alters what Crashlytics reports; native kernel/proc checks still
//     see the real root/emulator/debugger state.
//
// How a defender detects it:
//   - Compare telemetry values reported by Crashlytics/CommonUtils with native
//     signals read via raw syscalls/properties. A false reported value while a
//     native signal is positive indicates tampering/sanitization.
//
// Limitations:
//   - Native emulator/root heuristics can false-positive on custom devices;
//     this is a corroboration signal, not standalone proof.

#include "defender_common.hpp"

#include <cstdlib>
#include <string>

namespace defender {

struct CrashlyticsTelemetryInput {
    bool reported_rooted = false;
    bool reported_emulator = false;
    bool reported_debugger = false;
    std::string reported_device_model;
};

namespace {

bool native_root_signal(std::string& detail) {
    const char* const paths[] = {
        "/system/bin/su", "/system/xbin/su", "/sbin/su",
        "/data/adb/magisk", "/sbin/magisk", "/data/adb/ksu", "/data/adb/ap",
    };
    for (const char* p : paths) {
        if (raw_path_exists(p)) {
            detail = p;
            return true;
        }
    }
    if (android_property("ro.debuggable") == "1") {
        detail = "ro.debuggable=1";
        return true;
    }
    return false;
}

bool native_emulator_signal(std::string& detail) {
    const char* const paths[] = {"/dev/qemu_pipe", "/dev/goldfish_pipe", "/sys/qemu_trace"};
    for (const char* p : paths) {
        if (raw_path_exists(p)) {
            detail = p;
            return true;
        }
    }
    if (android_property("ro.kernel.qemu") == "1") {
        detail = "ro.kernel.qemu=1";
        return true;
    }
    const std::string fp = to_lower(android_property("ro.build.fingerprint"));
    if (fp.find("generic") != std::string::npos ||
        fp.find("emulator") != std::string::npos ||
        fp.find("sdk_gphone") != std::string::npos) {
        detail = "fingerprint=" + fp;
        return true;
    }
    const std::string hw = to_lower(android_property("ro.hardware"));
    if (hw.find("goldfish") != std::string::npos ||
        hw.find("ranchu") != std::string::npos || hw.find("qemu") != std::string::npos) {
        detail = "ro.hardware=" + hw;
        return true;
    }
    return false;
}

bool native_debugger_signal(std::string& detail) {
    std::string status;
    if (!read_file("/proc/self/status", status, 64 * 1024)) return false;
    for (const std::string& line : split_lines(status)) {
        if (line.rfind("TracerPid:", 0) == 0) {
            std::string value = line.substr(10);
            const long pid = std::strtol(value.c_str(), nullptr, 10);
            if (pid > 0) {
                detail = "TracerPid=" + std::to_string(pid);
                return true;
            }
            return false;
        }
    }
    return false;
}

}  // namespace

CheckResult audit_crashlytics_telemetry(const CrashlyticsTelemetryInput& in) {
    std::string hits;
    int score = 0;

    std::string detail;
    const bool root = native_root_signal(detail);
    if (root && !in.reported_rooted) {
        if (!hits.empty()) hits += "; ";
        hits += "rooted reported=false native=" + detail;
        score += 3;
    }

    detail.clear();
    const bool emu = native_emulator_signal(detail);
    if (emu && !in.reported_emulator) {
        if (!hits.empty()) hits += "; ";
        hits += "emulator reported=false native=" + detail;
        score += 3;
    }

    detail.clear();
    const bool dbg = native_debugger_signal(detail);
    if (dbg && !in.reported_debugger) {
        if (!hits.empty()) hits += "; ";
        hits += "debugger reported=false native=" + detail;
        score += 3;
    }

    const std::string native_model = android_property("ro.product.model");
    if (!in.reported_device_model.empty() && !native_model.empty() &&
        in.reported_device_model != native_model) {
        if (!hits.empty()) hits += "; ";
        hits += "model reported=" + in.reported_device_model + " native=" + native_model;
        score += 1;
    }

    if (score >= 3) {
        detail::log_impl("Crashlytics telemetry mismatch: %s", hits.c_str());
        return hit_result("crashlytics_telemetry",
                          score >= 6 ? Severity::High : Severity::Medium,
                          "environment telemetry mismatch score=" + std::to_string(score) +
                              ": " + hits);
    }
    if (score > 0) {
        return clean_result("crashlytics_telemetry",
                            "weak telemetry mismatch: " + hits);
    }
    return clean_result("crashlytics_telemetry",
                        "Crashlytics environment telemetry matches native signals");
}

}  // namespace defender
