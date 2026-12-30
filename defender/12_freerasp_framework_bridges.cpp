// 12_freerasp_framework_bridges.cpp
//
// DEFENDER PERSPECTIVE: How freeRASP plug-ins for Flutter, React Native and
// Kotlin Multiplatform (KMP) forward native events, and how to detect a
// silently broken bridge.
//
// Reference layout (from the SDK wrappers in tests/):
//
// Flutter (com.aheaditec.freerasp):
//   - handlers/TalsecThreatHandler (Kotlin object):
//       start(context, config) -> attachListener(context)
//                                 Talsec.start(context, config)
//                                 ScreenProtector.enable() on Android 14+
//       attach/detach/suspend/resume listener, attach/detach event sinks
//   - handlers/PluginThreatHandler (Kotlin object):
//       inner ThreatDetected/DeviceState/RaspExecutionState objects
//       ThreatDispatcher + ExecutionStateDispatcher (cache events while app
//       is in background, flush on resume)
//   - handlers/MethodCallHandler: MethodChannel "talsec.app/freerasp/methods"
//
// React Native (com.freeraspreactnative):
//   - PluginThreatHandler (object) with private listener objects
//   - ThreatListener(threatDetected, deviceState, raspExecutionState)
//   - ThreatDispatcher (dispatchThreat/dispatchMalware) and
//     ExecutionStateDispatcher
//   - FreeraspReactNativeModule bridges events over native modules
//
// KMP (com.freeraspkmp):
//   - api/FreeraspKMP (object): suspend start(config), registerListener +
//     Talsec.start(context, nativeConfig), emitEvent() into SharedFlow with
//     eventCache when there are no collectors
//   - android/handlers/ThreatHandler implements all three listener groups
//
// What the bypass script targets:
//   - main.js Part 6 hooks Talsec.start, TalsecThreatHandler methods,
//     ThreatDispatcher.send(...) (wrong/old symbol), PluginThreatHandler
//     reflection, and FreeraspKMP.start/emitEvent.
//
// Defender idea:
//   - A native event counter (incremented from your C++ listener/instrumentation
//     and from independent native checks) should match the number of events
//     that actually reach the UI/platform bridge. A large gap or a permanently
//     silent bridge after Talsec reports "started" is a strong hook/suppression
//     signal.
//   - Keep this parity state in native memory; send it to the backend with
//     other telemetry instead of deciding solely inside Java/Kotlin.

#include "defender_common.hpp"

#include <atomic>
#include <mutex>
#include <string>
#include <unordered_map>

namespace defender {

// Tracks events seen by native code vs events delivered to the application
// layer (through Flutter EventChannel / RN module / KMP SharedFlow or your own
// JNI callback). All methods are thread-safe.
class EventParityMonitor {
public:
    void record_native_event(const std::string& category) {
        native_total_.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(mu_);
        ++native_by_category_[category];
    }

    void record_delivered_event(const std::string& category) {
        delivered_total_.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(mu_);
        ++delivered_by_category_[category];
    }

    void mark_bridge_started() { bridge_started_.store(true, std::memory_order_release); }
    bool bridge_started() const { return bridge_started_.load(std::memory_order_acquire); }

    unsigned long long native_total() const {
        return native_total_.load(std::memory_order_relaxed);
    }
    unsigned long long delivered_total() const {
        return delivered_total_.load(std::memory_order_relaxed);
    }
    unsigned long long missing_events() const {
        const auto n = native_total();
        const auto d = delivered_total();
        return n > d ? n - d : 0;
    }

    std::string missing_categories() const {
        std::lock_guard<std::mutex> lock(mu_);
        std::string out;
        for (const auto& kv : native_by_category_) {
            const auto it = delivered_by_category_.find(kv.first);
            const unsigned long long delivered =
                it == delivered_by_category_.end() ? 0ULL : it->second;
            if (kv.second > delivered) {
                if (!out.empty()) out += ", ";
                out += kv.first + ":" + std::to_string(kv.second - delivered);
            }
        }
        return out;
    }

private:
    std::atomic<unsigned long long> native_total_{0};
    std::atomic<unsigned long long> delivered_total_{0};
    std::atomic<bool> bridge_started_{false};
    mutable std::mutex mu_;
    std::unordered_map<std::string, unsigned long long> native_by_category_;
    std::unordered_map<std::string, unsigned long long> delivered_by_category_;
};

// Call after a short grace period (e.g. 2-5 seconds after app start) and
// periodically after resume. A mismatch means the JS/Kotlin bridge (or the
// listener registration) is being suppressed or misconfigured.
CheckResult verify_bridge_event_parity(const EventParityMonitor& monitor) {
    const auto missing = monitor.missing_events();
    if (missing > 0) {
        const std::string cats = monitor.missing_categories();
        std::string detail = std::to_string(missing) +
                             " native event(s) never reached the app layer";
        if (!cats.empty()) detail += " (" + cats + ")";
        detail::log_impl("bridge parity mismatch: %s", detail.c_str());
        return hit_result("framework_bridge_parity", Severity::High, detail);
    }

    const std::string detail =
        "native=" + std::to_string(monitor.native_total()) +
        " delivered=" + std::to_string(monitor.delivered_total()) +
        (monitor.bridge_started() ? " bridge=started" : " bridge=not_started");
    return clean_result("framework_bridge_parity", detail);
}

// Static checklist of bridge entry points that must remain functional.
// Use it as a documentation/version-pin reference: if an app builds with a
// newer SDK version and the expected symbol set changes, update this list and
// verify integration tests. (Runtime presence checks need JNI; keep the
// authoritative events native + backend.)
struct BridgeEntryPoint {
    const char* framework;
    const char* java_class;
    const char* members;
};

constexpr BridgeEntryPoint kBridgeEntryPoints[] = {
    {"Flutter", "com.aheaditec.freerasp.handlers.TalsecThreatHandler",
     "start,stop,attachListener,detachListener,suspendListener,resumeListener,attachEventSink"},
    {"Flutter", "com.aheaditec.freerasp.dispatchers.ThreatDispatcher",
     "dispatchThreat,dispatchMalware,onPause,onResume"},
    {"Flutter", "com.aheaditec.freerasp.dispatchers.ExecutionStateDispatcher",
     "dispatch,onPause,onResume"},
    {"Flutter", "com.aheaditec.freerasp.handlers.MethodCallHandler",
     "MethodChannel:talsec.app/freerasp/methods"},
    {"ReactNative", "com.freeraspreactnative.PluginThreatHandler",
     "threatDispatcher,executionStateDispatcher,threatDetected,deviceState,raspExecutionState"},
    {"ReactNative", "com.freeraspreactnative.dispatchers.ThreatDispatcher",
     "dispatchThreat,dispatchMalware"},
    {"KMP", "com.freeraspkmp.api.FreeraspKMP",
     "start,emitEvent,cleanup,blockScreenCapture"},
    {"KMP", "com.freeraspkmp.android.handlers.ThreatHandler",
     "onRootDetected,onDebuggerDetected,onHookDetected,onMalwareDetected,onAllChecksFinished"},
};

std::string framework_bridge_manifest_json() {
    std::string out = "[";
    bool first = true;
    for (const auto& e : kBridgeEntryPoints) {
        if (!first) out += ",";
        first = false;
        out += "{\"framework\":\"";
        out += e.framework;
        out += "\",\"class\":\"";
        out += e.java_class;
        out += "\",\"members\":\"";
        out += e.members;
        out += "\"}";
    }
    out += "]";
    return out;
}

}  // namespace defender
