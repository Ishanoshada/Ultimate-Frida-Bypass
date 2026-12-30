// 14_rasp_config_audit.cpp
//
// DEFENDER PERSPECTIVE: Auditing Talsec / freeRASP configuration so the SDK
// self-protection cannot be silently weakened.
//
// What the bypass script does (main.js Part 6):
//   - Hooks Talsec.start() to no-op.
//   - Hooks TalsecConfig$Builder.killOnBypass() to force false.
//   - Hooks Utils.computeSigningCertificateHash() to return a hardcoded value.
//
// Defensive rules:
//   - Package name and certificate hash passed to TalsecConfig.Builder MUST
//     be build-time constants, not derived from Context.getPackageName() or a
//     runtime/hookable API (the demo app itself warns: "Don't use
//     Context.getPackageName!").
//   - Certificate hash is base64 of the 32-byte SHA-256 signing certificate
//     digest. Validate its decoded length at startup/build time.
//   - In release builds require prod=true and killOnBypass=true for high-risk
//     apps (killOnBypass makes the SDK terminate the app if threat callbacks
//     are suppressed/hooked; see freeRASP changelog).
//   - Keep supportedAlternativeStores minimal; do not whitelist unknown stores.
//   - Verify the same values server-side (package + cert hash) with Play
//     Integrity / key attestation. A wrong cert hash can trigger tamper events.
//
// The function below is a pure native/offline audit you can run at build time
// or startup with values sourced from native code.

#include "defender_common.hpp"

#include <array>
#include <cctype>
#include <string>

namespace defender {

namespace {

int base64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

// Decode standard base64; returns false on invalid characters/padding.
bool base64_decode(const std::string& input, std::string& decoded) {
    decoded.clear();
    int val = 0;
    int val_bits = -8;
    for (unsigned char c : input) {
        if (c == '=' ) break;
        if (std::isspace(c)) continue;
        const int d = base64_value(static_cast<char>(c));
        if (d < 0) return false;
        val = (val << 6) + d;
        val_bits += 6;
        if (val_bits >= 0) {
            decoded.push_back(static_cast<char>((val >> val_bits) & 0xFF));
            val_bits -= 8;
        }
    }
    return !decoded.empty();
}

bool looks_like_email(const std::string& s) {
    const std::size_t at = s.find('@');
    if (at == std::string::npos || at == 0 || at + 1 >= s.size()) return false;
    if (s.find(' ') != std::string::npos) return false;
    const std::size_t dot = s.find('.', at + 1);
    return dot != std::string::npos && dot + 1 < s.size();
}

}  // namespace

struct RaspConfigAuditInput {
    std::string expected_package_name;  // build-time constant
    std::string actual_package_name;    // from Context at runtime (only for comparison)
    std::string cert_hash_base64;       // expected base64 SHA-256 signing cert digest
    std::string watcher_mail;
    bool is_prod = false;
    bool kill_on_bypass = false;
    bool expected_package_is_build_constant = false;
    int alternative_store_count = 0;
    bool screen_capture_blocking_used = false;
};

CheckResult audit_rasp_configuration(const RaspConfigAuditInput& in) {
    std::string issues;

    auto add = [&](const std::string& msg) {
        if (!issues.empty()) issues += "; ";
        issues += msg;
    };

    if (in.expected_package_name.empty()) {
        add("expected_package_missing");
    } else if (!in.expected_package_is_build_constant) {
        add("expected_package_not_build_constant");
    }
    if (!in.actual_package_name.empty() &&
        in.expected_package_name != in.actual_package_name) {
        add("package_name_mismatch(expected=" + in.expected_package_name +
            ",actual=" + in.actual_package_name + ")");
    }

    if (in.cert_hash_base64.empty()) {
        add("cert_hash_missing");
    } else {
        std::string decoded;
        if (!base64_decode(in.cert_hash_base64, decoded) || decoded.size() != 32) {
            add("cert_hash_not_base64_sha256");
        }
    }

    if (!looks_like_email(in.watcher_mail)) add("watcher_mail_invalid");
    if (!in.is_prod) add("isProd_false");
    if (!in.kill_on_bypass) add("killOnBypass_false");
    if (in.alternative_store_count > 2) add("too_many_alternative_stores");

    if (!issues.empty()) {
        detail::log_impl("RASP config audit issues: %s", issues.c_str());
        // Config gaps that disable self-defense are high severity; formatting
        // issues alone are medium. Keep one result with the worst context.
        const bool self_defense_off = !in.kill_on_bypass || !in.is_prod ||
                                      in.expected_package_name != in.actual_package_name;
        return hit_result("rasp_config_audit",
                          self_defense_off ? Severity::High : Severity::Medium,
                          "configuration issues: " + issues);
    }

    return clean_result("rasp_config_audit",
                        "Talsec/freeRASP config valid: build-time package, SHA-256 cert pin, "
                        "prod, killOnBypass, watcher mail OK");
}

}  // namespace defender
