// 16_developer_options_detection.cpp
//
// DEFENDER PERSPECTIVE: Developer options / ADB / USB debugging detection.
//
// What main.js does (Part 2):
//   - Hooks Settings.Secure/Settings.Global getInt/getString to return 0 for
//     development_settings_enabled and adb_enabled.
//
// Why that bypass is limited:
//   - It only patches the Java Settings API. Kernel-owned props, build.prop
//     and USB gadget sysfs state remain observable from native code.
//
// How a defender detects it:
//   - Read build/ADB properties through native property APIs and cross-check
//     USB functions/state under /sys/class/android_usb.
//   - Require multiple independent signals before escalating, because some
//     OEMs keep persist.sys.usb.config=mtp,adb by default.
//
// Limitations:
//   - Java Settings checks still matter for UI state (developer options
//     toggle); report telemetry instead of hard-blocking on a single prop.

#include "defender_common.hpp"

#include <string>
#include <vector>

namespace defender {

namespace {

bool file_contains_ci(const char* path, const char* needle) {
    std::string content;
    if (!read_file(path, content, 4096)) return false;
    return contains_case_insensitive(content, needle);
}

std::string read_trimmed(const char* path) {
    std::string value;
    if (!read_file(path, value, 256)) return {};
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r' ||
                              value.back() == ' ' || value.back() == '\t')) {
        value.pop_back();
    }
    return value;
}

}  // namespace

CheckResult detect_developer_options() {
    std::string hits;
    int score = 0;

    auto add = [&](const std::string& label, int weight) {
        if (!hits.empty()) hits += "; ";
        hits += label;
        score += weight;
    };

    const std::string debuggable = android_property("ro.debuggable");
    if (debuggable == "1") add("ro.debuggable=1", 3);

    const std::string build_type = android_property("ro.build.type");
    if (build_type == "userdebug" || build_type == "eng") {
        add("ro.build.type=" + build_type, 2);
    }

    const std::string build_tags = android_property("ro.build.tags");
    if (build_tags.find("test-keys") != std::string::npos) {
        add("ro.build.tags=test-keys", 2);
    }

    const std::string adb_secure = android_property("ro.adb.secure");
    if (!adb_secure.empty() && adb_secure == "0") {
        add("ro.adb.secure=0", 2);
    }

    const std::string adb_root = android_property("service.adb.root");
    if (adb_root == "1") add("service.adb.root=1", 3);

    const std::string usb_config = android_property("persist.sys.usb.config");
    if (contains_case_insensitive(usb_config, "adb")) {
        add("persist.sys.usb.config=" + usb_config, 1);
    }

    // USB gadget sysfs (kernel-owned, not the Java Settings provider).
    const std::string usb_state = read_trimmed("/sys/class/android_usb/android0/state");
    const std::string usb_functions = read_trimmed("/sys/class/android_usb/android0/functions");
    if (contains_case_insensitive(usb_functions, "adb")) {
        add("usb_functions=" + usb_functions, 2);
    }
    if (usb_state == "CONNECTED" && contains_case_insensitive(usb_functions, "adb")) {
        add("usb_state=CONNECTED", 1);
    }

    if (file_contains_ci("/proc/cmdline", "androidboot.force_normal_boot=0")) {
        // Not a strong signal by itself; informational only (weight 0).
        add("androidboot.force_normal_boot=0", 0);
    }

    if (score >= 4) {
        detail::log_impl("developer/ADB indicators (score=%d): %s", score, hits.c_str());
        return hit_result("developer_options", score >= 6 ? Severity::High : Severity::Medium,
                          "developer/ADB indicators score=" + std::to_string(score) +
                              ": " + hits);
    }

    if (score > 0) {
        return clean_result("developer_options",
                            "weak developer/ADB indicators score=" + std::to_string(score) +
                                ": " + hits);
    }
    return clean_result("developer_options", "developer/ADB checks clean");
}

}  // namespace defender
