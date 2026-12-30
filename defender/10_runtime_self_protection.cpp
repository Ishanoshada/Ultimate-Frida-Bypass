// 10_runtime_self_protection.cpp
//
// DEFENDER PERSPECTIVE: Coordinating the checks as a risk engine.
//
// The previous nine files each answer one question. Real defense combines
// them:
//   - Run checks at randomized times/points (not one fixed check at startup).
//   - Cross-check independent layers (Java + native + kernel + server).
//   - Never trust a single boolean exposed to Java; keep the final decision
//     and signing in native code, and send a server-verified attestation.
//
// This file declares the nine check functions and aggregates their results
// into a report/score that you could send to your backend together with a
// nonce-signed Play Integrity token or hardware key attestation.

#include "defender_common.hpp"

#include <chrono>
#include <cstdio>
#include <string>
#include <vector>

namespace defender {

// Declarations implemented in files 01-09.
CheckResult detect_frida_ports();
CheckResult detect_suspicious_processes();
CheckResult detect_memory_map_artifacts();
CheckResult detect_suspicious_threads();
CheckResult detect_root_artifacts();
CheckResult detect_emulator_artifacts();
CheckResult detect_debugger_artifacts();
CheckResult detect_hook_artifacts();
CheckResult verify_tls_pinning_selftest();
CheckResult detect_rasp_keyword_artifacts();

using CheckFn = CheckResult (*)();

inline int severity_weight(Severity s) {
    switch (s) {
        case Severity::Info: return 0;
        case Severity::Low: return 5;
        case Severity::Medium: return 15;
        case Severity::High: return 35;
        case Severity::Critical: return 60;
    }
    return 0;
}

AttestationReport run_all_checks() {
    static const CheckFn checks[] = {
        &detect_frida_ports,
        &detect_suspicious_processes,
        &detect_memory_map_artifacts,
        &detect_suspicious_threads,
        &detect_root_artifacts,
        &detect_emulator_artifacts,
        &detect_debugger_artifacts,
        &detect_hook_artifacts,
        &verify_tls_pinning_selftest,
        &detect_rasp_keyword_artifacts,
    };

    AttestationReport report;
    report.timestamp_ms = static_cast<long long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());

    for (CheckFn fn : checks) {
        CheckResult r;
        try {
            r = fn();
        } catch (...) {
            // A throwing check should never crash the app; record it as a
            // low-severity telemetry gap instead.
            r = clean_result("unknown_check", "check threw an exception");
        }

        if (r.detected) {
            report.risk_score += severity_weight(r.severity);
            if (static_cast<int>(r.severity) > static_cast<int>(report.max_severity)) {
                report.max_severity = r.severity;
            }
        }
        report.results.push_back(std::move(r));
    }

    if (report.risk_score > 100) report.risk_score = 100;
    return report;
}

// Minimal JSON serializer (no external dependency). Detail strings are
// escaped sufficiently for logging/telemetry; for production prefer a JSON
// library and sign the payload.
inline std::string escape_json(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned char>(c));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

std::string report_to_json(const AttestationReport& report) {
    std::string json = "{";
    json += "\"risk_score\":" + std::to_string(report.risk_score) + ",";
    json += "\"max_severity\":\"" + std::string(severity_name(report.max_severity)) + "\",";
    json += "\"timestamp_ms\":" + std::to_string(report.timestamp_ms) + ",";
    json += "\"results\":[";
    for (std::size_t i = 0; i < report.results.size(); ++i) {
        const CheckResult& r = report.results[i];
        if (i) json += ",";
        json += "{\"id\":\"" + escape_json(r.id) + "\",";
        json += "\"detected\":" + std::string(r.detected ? "true" : "false") + ",";
        json += "\"severity\":\"" + std::string(severity_name(r.severity)) + "\",";
        json += "\"detail\":\"" + escape_json(r.detail) + "\"}";
    }
    json += "]}";
    return json;
}

// Integration guidance (see README.md in this folder):
//   - Decide policy on the SERVER using risk_score + integrity verdict, never
//     in a single client-side `if (isHooked) exit()` branch.
//   - Send report json together with a random nonce and a Play Integrity /
//     hardware key attestation token; verify nonce freshness and signature
//     server-side.
//   - Keep high-value feature gates fail-closed only for High/Critical
//     combinations corroborated by the server, and log false positives.
//   - Schedule checks with jitter and split them across multiple threads so a
//     single hook cannot silence the entire pipeline.
//   - Store expected pins/keys in native code and verify the app's signing
//     certificate hash from native + server; do not trust Java Build fields.

}  // namespace defender

#if defined(DEFENDER_DEMO_MAIN)
int main() {
    const defender::AttestationReport report = defender::run_all_checks();
    std::printf("%s\n", defender::report_to_json(report).c_str());
    return report.risk_score >= 35 ? 1 : 0;
}
#endif
