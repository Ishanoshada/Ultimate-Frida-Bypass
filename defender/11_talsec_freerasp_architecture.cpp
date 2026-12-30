// 11_talsec_freerasp_architecture.cpp
//
// DEFENDER PERSPECTIVE: How Talsec / freeRASP actually works and how to keep
// its integration contract intact.
//
// Integration flow used by Talsec / freeRASP Android SDK:
//   1. Build a TalsecConfig from BUILD-TIME constants:
//        TalsecConfig.Builder(EXPECTED_PACKAGE_NAME, EXPECTED_CERT_HASH_BASE64)
//            .watcherMail("security@example.com")
//            .supportedAlternativeStores(...)
//            .prod(true)              // release vs debug behaviour
//            .killOnBypass(true)      // SDK self-defense if callbacks are
//                                     // suppressed/hooked by an attacker
//            .build();
//   2. Register three listener groups:
//        ThreatListener(threatDetected, deviceState, raspExecutionState)
//            .registerListener(context);
//   3. Start the SDK:
//        Talsec.start(context, config);
//
// The SDK then runs native/Java checks and invokes callbacks grouped as:
//   - ThreatListener.ThreatDetected  (16 callbacks: root, debugger, emulator,
//     tamper, untrusted install, hook, device binding, obfuscation, malware,
//     automation, screenshot, screen recording, multi-instance, unsecure wifi,
//     time spoofing, location spoofing)
//   - ThreatListener.DeviceState     (5 callbacks: unlocked device, hardware
//     keystore unavailable, developer mode, ADB enabled, system VPN)
//   - ThreatListener.RaspExecutionState.onAllChecksFinished()
//
// What main.js Part 6 tries to do:
//   - Hook Talsec.start(...) to no-op so checks never run.
//   - Hook the callback classes / listener registration so the app sees nothing.
//   - Force killOnBypass(false) and spoof certificate hash values.
//
// Why this file exists (defender side):
//   - If Talsec.start is bypassed, NO callback fires. A defender can notice
//     that "onAllChecksFinished" never arrives within an expected budget and
//     treat silence as itself suspicious (see file 15's watchdog idea).
//   - Verify the integration contract at startup: expected package name is a
//     build constant (never Context.getPackageName()), certificate hash is
//     configured and base64 SHA-256, prod + killOnBypass are enabled in
//     release, and all three listener groups are registered.
//   - Send callback events + server-verified integrity verdicts to your
//     backend; never rely on one on-device boolean.

#include "defender_common.hpp"

#include <array>
#include <string>

namespace defender {

namespace {

struct CallbackSpec {
    const char* group;
    const char* callback;
    const char* category;
    Severity severity;
};

// Mirrors the public callback surface of freeRASP / Talsec (Android/KMP/
// Flutter/ReactNative all wrap the same ThreatListener API).
constexpr CallbackSpec kTalsecCallbacks[] = {
    {"ThreatDetected", "onRootDetected", "privileged_access", Severity::Critical},
    {"ThreatDetected", "onDebuggerDetected", "debug", Severity::High},
    {"ThreatDetected", "onEmulatorDetected", "simulator", Severity::Medium},
    {"ThreatDetected", "onTamperDetected", "app_integrity", Severity::Critical},
    {"ThreatDetected", "onUntrustedInstallationSourceDetected", "unofficial_store", Severity::Medium},
    {"ThreatDetected", "onHookDetected", "hooks", Severity::Critical},
    {"ThreatDetected", "onDeviceBindingDetected", "device_binding", Severity::High},
    {"ThreatDetected", "onObfuscationIssuesDetected", "obfuscation", Severity::Medium},
    {"ThreatDetected", "onMalwareDetected", "malware", Severity::Critical},
    {"ThreatDetected", "onAutomationDetected", "automation", Severity::High},
    {"ThreatDetected", "onScreenshotDetected", "screenshot", Severity::Low},
    {"ThreatDetected", "onScreenRecordingDetected", "screen_recording", Severity::Low},
    {"ThreatDetected", "onMultiInstanceDetected", "multi_instance", Severity::Medium},
    {"ThreatDetected", "onUnsecureWifiDetected", "unsecure_wifi", Severity::Medium},
    {"ThreatDetected", "onTimeSpoofingDetected", "time_spoofing", Severity::High},
    {"ThreatDetected", "onLocationSpoofingDetected", "location_spoofing", Severity::Medium},
    {"DeviceState", "onUnlockedDeviceDetected", "device_unlocked", Severity::Medium},
    {"DeviceState", "onHardwareBackedKeystoreNotAvailableDetected", "secure_hardware", Severity::High},
    {"DeviceState", "onDeveloperModeDetected", "dev_mode", Severity::Medium},
    {"DeviceState", "onADBEnabledDetected", "adb_enabled", Severity::Medium},
    {"DeviceState", "onSystemVPNDetected", "system_vpn", Severity::Low},
    {"RaspExecutionState", "onAllChecksFinished", "execution_state", Severity::Info},
};

std::string count_groups() {
    int td = 0, ds = 0, rs = 0;
    for (const auto& c : kTalsecCallbacks) {
        const std::string g = c.group;
        if (g == "ThreatDetected") ++td;
        else if (g == "DeviceState") ++ds;
        else if (g == "RaspExecutionState") ++rs;
    }
    return "ThreatDetected=" + std::to_string(td) + ", DeviceState=" +
           std::to_string(ds) + ", RaspExecutionState=" + std::to_string(rs);
}

}  // namespace

struct IntegrationContract {
    bool listener_registered = false;
    bool talsec_started = false;
    bool all_three_listener_groups = false;  // ThreatDetected, DeviceState, RaspExecutionState
    bool kill_on_bypass = false;
    bool is_prod = false;
    bool expected_package_is_build_constant = false;
    bool expected_package_matches = false;
    bool cert_hash_configured = false;
    bool watcher_mail_configured = false;
};

// Startup self-audit of the Talsec/freeRASP integration contract.
// Call this from your app's startup verification code (native/JNI) and report
// the result to your backend. It is NOT a replacement for server-side checks.
CheckResult verify_talsec_integration_contract(const IntegrationContract& c) {
    std::string problems;
    auto fail = [&](const char* msg) {
        if (!problems.empty()) problems += "; ";
        problems += msg;
    };

    if (!c.listener_registered) fail("listener_not_registered");
    if (!c.talsec_started) fail("talsec_start_not_called");
    if (!c.all_three_listener_groups) fail("listener_groups_missing");
    if (!c.kill_on_bypass) fail("killOnBypass_disabled");
    if (!c.is_prod) fail("isProd_false");
    if (!c.expected_package_is_build_constant) {
        fail("expectedPackageName_not_build_constant");
    }
    if (!c.expected_package_matches) fail("package_name_mismatch");
    if (!c.cert_hash_configured) fail("certificate_hash_missing");
    if (!c.watcher_mail_configured) fail("watcherMail_missing");

    if (!problems.empty()) {
        detail::log_impl("Talsec integration contract gap: %s", problems.c_str());
        return hit_result("talsec_integration_contract", Severity::High,
                          "SDK integration weak/incomplete: " + problems);
    }

    return clean_result("talsec_integration_contract",
                        "contract OK; callback surface: " + count_groups());
}

// Useful for build-time verification tooling and documentation generation.
std::string talsec_callback_surface_json() {
    std::string out = "[";
    bool first = true;
    for (const auto& c : kTalsecCallbacks) {
        if (!first) out += ",";
        first = false;
        out += "{\"group\":\"";
        out += c.group;
        out += "\",\"callback\":\"";
        out += c.callback;
        out += "\",\"category\":\"";
        out += c.category;
        out += "\",\"severity\":\"";
        out += severity_name(c.severity);
        out += "\"}";
    }
    out += "]";
    return out;
}

}  // namespace defender
