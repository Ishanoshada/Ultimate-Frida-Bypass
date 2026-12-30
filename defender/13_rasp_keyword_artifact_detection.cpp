// 13_rasp_keyword_artifact_detection.cpp
//
// DEFENDER PERSPECTIVE: Consolidated "same keyword" artifact scanner.
//
// RASP SDKs (Talsec/freeRASP, and the bypass script's own detectors) rely on
// known artifact keywords. The bypass script's Part 1 filters BufferedReader
// lines containing these words, and its Part 13 scrubs a small subset
// ("frida", "gum-js-loop", "linjector", "gmain", "agent") from read buffers.
//
// This file scans kernel-owned /proc files directly with raw syscalls and
// groups signatures by category so you can require corroboration and report
// telemetry instead of hard-blocking on one hit:
//
//   Instrumentation : frida, frida-server, re.frida.server, frida-agent,
//                     frida-gadget, gum-js-loop, gum-js, linjector,
//                     pool-frida, gmain, gdbus
//   Root / tamper   : magisk, kernelsu, apatch, supersu, superuser, busybox,
//                     /system/bin/su, /system/xbin/su, /sbin/su, /data/adb,
//                     overlay mount markers
//   Hooking / Xposed: xposed, lsposed, edxposed, riru, zygisk, substrate,
//                     shamiko
//   Emulator        : qemu_pipe, goldfish_pipe, qemu_trace, goldfish, ranchu,
//                     sdk_gphone, generic_x86, android-x86, ro.kernel.qemu
//   Debug           : tracerpid, jdwp, isdebuggerconnected, waitingfordebugger
//   Insecure config : development_settings_enabled, adb_enabled,
//                     ro.debuggable, test-keys, ro.boot.verifiedbootstate=orange
//
// False-positive warning:
//   "agent", "root", "su" etc. are very common substrings. Signatures below
//   use specific paths/tokens and require multiple categories/hits for higher
//   severity. Never act on a single keyword alone.

#include "defender_common.hpp"

#include <array>
#include <map>
#include <string>
#include <vector>

namespace defender {

namespace {

enum class Category { Instrumentation, RootTamper, Hooking, Emulator, Debug, InsecureConfig };

const char* category_name(Category c) {
    switch (c) {
        case Category::Instrumentation: return "instrumentation";
        case Category::RootTamper: return "root_tamper";
        case Category::Hooking: return "hooking";
        case Category::Emulator: return "emulator";
        case Category::Debug: return "debug";
        case Category::InsecureConfig: return "insecure_config";
    }
    return "unknown";
}

struct Signature {
    const char* needle;
    Category category;
    Severity severity;
};

// Strong, fairly specific signatures. Kept lowercase; matching is
// case-insensitive.
constexpr Signature kSignatures[] = {
    // Instrumentation / Frida family
    {"frida", Category::Instrumentation, Severity::High},
    {"gum-js-loop", Category::Instrumentation, Severity::High},
    {"gum-js", Category::Instrumentation, Severity::High},
    {"linjector", Category::Instrumentation, Severity::High},
    {"re.frida.server", Category::Instrumentation, Severity::High},
    {"frida-server", Category::Instrumentation, Severity::High},
    {"frida-agent", Category::Instrumentation, Severity::High},
    {"frida-gadget", Category::Instrumentation, Severity::High},
    {"pool-frida", Category::Instrumentation, Severity::High},
    {"gmain", Category::Instrumentation, Severity::Medium},
    {"gdbus", Category::Instrumentation, Severity::Medium},
    {"memfd:frida", Category::Instrumentation, Severity::High},

    // Root / tampering
    {"magisk", Category::RootTamper, Severity::High},
    {"kernelsu", Category::RootTamper, Severity::High},
    {"apatch", Category::RootTamper, Severity::High},
    {"supersu", Category::RootTamper, Severity::High},
    {"superuser", Category::RootTamper, Severity::Medium},
    {"busybox", Category::RootTamper, Severity::Medium},
    {"/system/bin/su", Category::RootTamper, Severity::High},
    {"/system/xbin/su", Category::RootTamper, Severity::High},
    {"/sbin/su", Category::RootTamper, Severity::High},
    {"/data/adb", Category::RootTamper, Severity::High},

    // Hooking frameworks
    {"xposed", Category::Hooking, Severity::High},
    {"lsposed", Category::Hooking, Severity::High},
    {"edxposed", Category::Hooking, Severity::High},
    {"riru", Category::Hooking, Severity::High},
    {"zygisk", Category::Hooking, Severity::High},
    {"substrate", Category::Hooking, Severity::High},
    {"shamiko", Category::Hooking, Severity::Medium},

    // Emulator
    {"qemu_pipe", Category::Emulator, Severity::High},
    {"goldfish_pipe", Category::Emulator, Severity::High},
    {"qemu_trace", Category::Emulator, Severity::High},
    {"goldfish", Category::Emulator, Severity::Medium},
    {"ranchu", Category::Emulator, Severity::Medium},
    {"sdk_gphone", Category::Emulator, Severity::High},
    {"generic_x86", Category::Emulator, Severity::High},
    {"android-x86", Category::Emulator, Severity::Medium},
    {"ro.kernel.qemu", Category::Emulator, Severity::High},

    // Debugger / tracer
    {"tracerpid", Category::Debug, Severity::Medium},
    {"jdwp", Category::Debug, Severity::Medium},
    {"isdebuggerconnected", Category::Debug, Severity::Medium},
    {"waitingfordebugger", Category::Debug, Severity::Medium},

    // Insecure settings / build props
    {"development_settings_enabled", Category::InsecureConfig, Severity::Medium},
    {"adb_enabled", Category::InsecureConfig, Severity::Medium},
    {"ro.debuggable", Category::InsecureConfig, Severity::Medium},
    {"ro.secure", Category::InsecureConfig, Severity::Medium},
    {"test-keys", Category::InsecureConfig, Severity::High},
    {"verifiedbootstate", Category::InsecureConfig, Severity::Medium},
    {"flash.locked", Category::InsecureConfig, Severity::Medium},
};

void scan_buffer(const std::string& source, const std::string& content,
                 std::map<Category, int>& counts,
                 std::vector<std::string>& examples) {
    const std::string lower = to_lower(content);

    for (const Signature& sig : kSignatures) {
        const std::string needle(sig.needle);
        if (lower.find(needle) == std::string::npos) continue;
        ++counts[sig.category];
        if (examples.size() < 30) {
            examples.push_back(std::string(category_name(sig.category)) + ":" +
                               needle + "@" + source);
        }
    }
}

}  // namespace

CheckResult detect_rasp_keyword_artifacts() {
    std::map<Category, int> counts;
    std::vector<std::string> examples;

    // Android properties (values included so spoofed/marker values are seen).
    const char* const prop_keys[] = {
        "ro.kernel.qemu", "ro.hardware", "ro.build.tags", "ro.product.model",
        "ro.build.fingerprint", "ro.debuggable", "ro.secure", "ro.boot.verifiedbootstate",
        "ro.boot.flash.locked", "service.adb.root",
    };
    std::string prop_text;
    for (const char* key : prop_keys) {
        const std::string value = android_property(key);
        if (!value.empty()) {
            prop_text += std::string(key) + "=" + value + "\n";
        }
    }

    struct ProcSource {
        const char* path;
        const char* label;
    };
    const ProcSource sources[] = {
        {"/proc/self/maps", "maps"},
        {"/proc/self/comm", "comm"},
        {"/proc/self/cmdline", "cmdline"},
        {"/proc/self/environ", "environ"},
        {"/proc/self/mountinfo", "mountinfo"},
        {"/proc/self/status", "status"},
    };

    for (const auto& src : sources) {
        std::string content;
        if (read_file(src.path, content, 1024 * 1024)) {
            scan_buffer(src.label, content, counts, examples);
        }
    }

    if (!prop_text.empty()) {
        scan_buffer("android_props", prop_text, counts, examples);
    }

    // Thread names too (catches native Frida threads even if maps were scrubbed).
    const auto tids = list_numeric_dir("/proc/self/task");
    for (const std::string& tid : tids) {
        std::string name;
        if (read_file(("/proc/self/task/" + tid + "/comm").c_str(), name, 256)) {
            scan_buffer("task/" + tid + "/comm", name, counts, examples);
        }
    }

    int total_hits = 0;
    int category_count = 0;
    std::string summary;
    for (const auto& kv : counts) {
        if (kv.second <= 0) continue;
        ++category_count;
        total_hits += kv.second;
        if (!summary.empty()) summary += ", ";
        summary += std::string(category_name(kv.first)) + "=" + std::to_string(kv.second);
    }

    if (total_hits == 0) {
        return clean_result("rasp_keyword_artifacts",
                            "no keyword artifacts found in kernel/proc sources");
    }

    std::string detail = "hits=" + std::to_string(total_hits) +
                         " categories=" + std::to_string(category_count) +
                         " (" + summary + ")";
    if (!examples.empty()) {
        detail += " e.g. ";
        for (std::size_t i = 0; i < examples.size() && i < 8; ++i) {
            if (i) detail += ", ";
            detail += examples[i];
        }
    }

    // Multiple independent categories (or a high-severity instrumentation hit)
    // raises confidence; single weak categories stay low/medium.
    Severity sev = Severity::Low;
    if (counts[Category::Instrumentation] > 0) sev = Severity::High;
    if (counts[Category::Hooking] > 0 || counts[Category::RootTamper] > 0) {
        if (static_cast<int>(sev) < static_cast<int>(Severity::High)) sev = Severity::High;
    }
    if (category_count >= 3) sev = Severity::Critical;

    detail::log_impl("rasp artifacts: %s", detail.c_str());
    return hit_result("rasp_keyword_artifacts", sev, detail);
}

}  // namespace defender
