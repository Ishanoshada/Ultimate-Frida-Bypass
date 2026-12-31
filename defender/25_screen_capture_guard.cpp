// 25_screen_capture_guard.cpp
//
// DEFENDER PERSPECTIVE: Screen capture / recording protection audit.
//
// What main.js does (Part 18):
//   - Hooks MediaProjectionManager.createScreenCaptureIntent() to return null
//     and reports "screen capture bypass active".
//
// Why that bypass is limited:
//   - Java hook on createScreenCaptureIntent only breaks an app flow; it does
//     not guarantee FLAG_SECURE is set on windows or that capture/recording
//     state is protected. A defender should verify window security flags and
//     monitor MediaProjection/virtual-display state from native/JNI.
//
// How a defender detects/guards it:
//   - Keep a native DisplaySecurityPolicy record fed from trusted JNI calls:
//       * FLAG_SECURE set on sensitive activities
//       * no active MediaProjection / virtual display capture
//       * no overlay obscuring sensitive UI
//       * screenshot/screen-recording callbacks wired to the same native state
//   - Audit the record and report risk to the backend.
//
// Limitations:
//   - The actual window flag lives in the Java WindowManager; native code needs
//     a trusted JNI bridge (or WindowInsetsController/SurfaceControl checks) to
//     read it. This file is the policy/audit layer.

#include "defender_common.hpp"

#include <string>

namespace defender {

struct DisplaySecurityInput {
    bool secure_flag_set = false;          // WindowManager.LayoutParams.FLAG_SECURE
    bool media_projection_active = false;  // screen capture / recording active
    bool overlay_obscured = false;         // untrusted overlay / obscured touch
    bool screen_capture_blocked = false;   // app-level blockScreenCapture enabled
    bool screenshot_callback_wired = false;
};

CheckResult audit_display_security(const DisplaySecurityInput& in) {
    std::string issues;
    int score = 0;

    auto add = [&](const std::string& msg, int weight) {
        if (!issues.empty()) issues += "; ";
        issues += msg;
        score += weight;
    };

    if (in.media_projection_active) add("media_projection_active", 3);
    if (in.overlay_obscured) add("overlay_obscured", 2);
    if (!in.secure_flag_set) add("flag_secure_missing", 2);
    if (!in.screen_capture_blocked) add("screen_capture_block_not_enabled", 1);
    if (!in.screenshot_callback_wired) add("screenshot_callback_not_wired", 1);

    if (!issues.empty()) {
        detail::log_impl("display security issues: %s", issues.c_str());
        return hit_result("screen_capture_guard",
                          score >= 3 ? Severity::High : Severity::Medium,
                          "display security score=" + std::to_string(score) +
                              ": " + issues);
    }

    return clean_result("screen_capture_guard",
                        "FLAG_SECURE set; no MediaProjection/overlay; capture callbacks wired");
}

}  // namespace defender
