// 23_pairip_license_integrity.cpp
//
// DEFENDER PERSPECTIVE: PairIP license verification integrity.
//
// What main.js does (Part 7):
//   - Repeatedly tries to hook com.pairip.licensecheck.LicenseClient:
//       handleError() -> no-op
//       connectToLicensingService() -> skipped
//       performLocalInstallerCheck() -> true
//
// Why that bypass is limited:
//   - It only suppresses client-side license callbacks. Server-issued license
//     tokens, nonce freshness and app signing checks remain verifiable.
//
// How a defender detects it:
//   - Keep a native license state record updated only by the real license
//     library and audit it: license_valid, local installer check result,
//     error callback observed, freshness of last successful check, and app
//     signing cert pin match.
//   - Missing/failed/stale state or an error being swallowed is flagged.
//
// Limitations:
//   - Inputs must come from native code, not from hookable Java getters.
//   - Final entitlement should be enforced by your licensing backend.

#include "defender_common.hpp"

#include <string>

namespace defender {

struct LicenseIntegrityInput {
    bool license_valid = false;
    bool local_installer_check_ok = false;
    bool handle_error_called = false;
    long long last_success_age_ms = -1;  // -1: never succeeded
    bool signing_cert_matches = false;
    bool server_token_verified = false;
};

CheckResult audit_pairip_license_integrity(const LicenseIntegrityInput& in) {
    std::string issues;
    int score = 0;

    auto add = [&](const std::string& msg, int weight) {
        if (!issues.empty()) issues += "; ";
        issues += msg;
        score += weight;
    };

    if (!in.license_valid) add("license_invalid", 3);
    if (!in.local_installer_check_ok) add("local_installer_check_failed", 2);
    if (in.handle_error_called) add("handle_error_observed", 2);
    if (in.last_success_age_ms < 0) {
        add("license_never_verified", 2);
    } else if (in.last_success_age_ms > 24LL * 60 * 60 * 1000) {
        add("license_check_stale", 2);
    }
    if (!in.signing_cert_matches) add("signing_cert_mismatch", 3);
    if (!in.server_token_verified) add("server_token_not_verified", 1);

    if (!issues.empty()) {
        detail::log_impl("PairIP license integrity issues: %s", issues.c_str());
        return hit_result("pairip_license_integrity",
                          score >= 5 ? Severity::High : Severity::Medium,
                          "license verification indicators score=" + std::to_string(score) +
                              ": " + issues);
    }

    return clean_result("pairip_license_integrity",
                        "license valid; installer check ok; fresh; signing cert and token verified");
}

}  // namespace defender
