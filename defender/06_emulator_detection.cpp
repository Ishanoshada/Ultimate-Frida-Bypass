// 06_emulator_detection.cpp
//
// DEFENDER PERSPECTIVE: Emulator / virtual device detection.
//
// What the bypass script does (see main.js Part 3):
//   - Mutates static fields of android.os.Build (MODEL, FINGERPRINT, ...).
//   - Hooks android.os.SystemProperties.get(String) for a handful of keys.
//   - Spoofs TelephonyManager getters.
//
// Why that bypass is limited:
//   - Java field/property spoofing does not change kernel devices, native
//     properties read from other code paths, or hardware-backed attestation.
//   - Emulators leave device nodes (/dev/qemu_pipe, /dev/goldfish_pipe),
//     QEMU kernel markers and property inconsistencies.
//
// How a defender detects it:
//   - Combine several independent signals and require a score threshold so a
//     single spoofed property does not trigger a false positive.
//   - Use native property reads + device-node checks + cpuinfo/kernel checks.
//   - Strongest control: Play Integrity API / hardware key attestation,
//     verified on your server with a nonce.
//
// Limitations:
//   - Power users and developers legitimately use emulators; decide policy
//     per app/business risk rather than silently banning.
//   - Apps can be run in custom ARM translation layers on emulators; treat as
//     risk scoring, not a hard boundary.
//   - The attacker can also hook the native functions used here, so combine
//     with server-side attestation.

#include "defender_common.hpp"

#include <string>
#include <vector>

#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif

namespace defender {

namespace {

bool prop_contains_any(const std::string& value, const std::vector<std::string>& needles) {
    const std::string low = to_lower(value);
    for (const std::string& n : needles) {
        if (low.find(n) != std::string::npos) return true;
    }
    return false;
}

struct Signal {
    std::string name;
    bool hit;
};

}  // namespace

CheckResult detect_emulator_artifacts() {
    std::vector<Signal> signals;
    std::string details;

    auto add_signal = [&](const std::string& name, bool hit) {
        signals.push_back({name, hit});
        if (hit) {
            if (!details.empty()) details += "; ";
            details += name;
        }
    };

    // 1. Kernel / device node indicators.
    add_signal("/dev/qemu_pipe", raw_path_exists("/dev/qemu_pipe"));
    add_signal("/dev/goldfish_pipe", raw_path_exists("/dev/goldfish_pipe"));
    add_signal("/sys/qemu_trace", raw_path_exists("/sys/qemu_trace"));
    add_signal("qemu_malloc_debug",
               raw_path_exists("/system/lib/libc_malloc_debug_qemu.so") ||
                   raw_path_exists("/system/lib64/libc_malloc_debug_qemu.so"));

    // 2. Native Android properties (not the hooked Java SystemProperties path).
    const std::string qemu = android_property("ro.kernel.qemu");
    add_signal("prop:ro.kernel.qemu=" + qemu, qemu == "1");

    const std::string hardware = android_property("ro.hardware");
    add_signal("prop:ro.hardware=" + hardware,
               prop_contains_any(hardware, {"goldfish", "ranchu", "qemu"}));

    const std::string fingerprint = android_property("ro.build.fingerprint");
    add_signal("prop:fingerprint",
               prop_contains_any(fingerprint, {"generic", "sdk_gphone", "emulator", "android-x86"}));

    const std::string model = android_property("ro.product.model");
    add_signal("prop:model=" + model,
               prop_contains_any(model, {"sdk_gphone", "emulator", "android sdk built for"}));

    // 3. Kernel / CPU markers.
    std::string version;
    if (read_file("/proc/version", version, 4096)) {
        add_signal("proc:version", prop_contains_any(version, {"qemu", "goldfish", "ranchu"}));
    }

    std::string cpuinfo;
    if (read_file("/proc/cpuinfo", cpuinfo, 256 * 1024)) {
        // "hypervisor" flag is common on VMs/emulators but can appear on some
        // cloud/ARM hardware; treat as one signal only.
        add_signal("proc:cpuinfo_hypervisor",
                   prop_contains_any(cpuinfo, {"hypervisor", "goldfish", "ranchu"}));
    }

    int hit_count = 0;
    for (const Signal& s : signals) {
        if (s.hit) ++hit_count;
    }

    // Requiring >= 2 independent signals reduces false positives from a single
    // spoofed Build field or a developer device.
    if (hit_count >= 2) {
        detail::log_impl("emulator signals=%d details=%s", hit_count, details.c_str());
        Severity sev = hit_count >= 4 ? Severity::High : Severity::Medium;
        return hit_result("emulator_artifacts", sev,
                          std::to_string(hit_count) + "/" + std::to_string(signals.size()) +
                              " emulator signals: " + details);
    }

    return clean_result("emulator_artifacts",
                        hit_count == 0 ? "no emulator indicators"
                                       : "single weak signal only: " + details);
}

}  // namespace defender
