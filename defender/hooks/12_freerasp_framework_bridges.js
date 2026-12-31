/*
 * 12_freerasp_framework_bridges.js
 * Frida hook for 12_freerasp_framework_bridges.cpp
 *
 * Defender check:
 *   - EventParityMonitor tracks native events vs delivered events through the
 *     Flutter / React Native / KMP bridges; verify_bridge_event_parity() flags
 *     any native event that never reaches the app layer.
 *
 * Hook strategy:
 *   - Suppress all known Flutter / React Native / KMP bridge entry points so
 *     security events are never delivered.
 *   - Best effort: if the C++ EventParityMonitor methods are exported in the
 *     native library, replace record_native_event/record_delivered_event with
 *     no-ops so the parity check sees 0/0 instead of native>delivered.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-12]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  // ---- best-effort native parity counter neutralization ----
  function neutralizeParitySymbols() {
    var replaced = 0;
    try {
      var modules = Process.enumerateModulesSync();
      for (var mi = 0; mi < modules.length; mi++) {
        var syms = [];
        try { syms = modules[mi].enumerateSymbolsSync(); } catch (e) { continue; }
        for (var i = 0; i < syms.length; i++) {
          var sym = syms[i];
          if (!sym || !sym.name || !sym.address) continue;
          var n = sym.name;
          if (n.indexOf("record_native_event") !== -1 ||
              n.indexOf("record_delivered_event") !== -1) {
            try {
              Interceptor.replace(sym.address, new NativeCallback(function () {}, "void", []));
              replaced++;
            } catch (e) {}
          }
        }
      }
    } catch (e) {}
    if (replaced > 0) log("neutralized " + replaced + " native parity symbol(s)");
  }

  function suppressAll(cls, methods, label) {
    for (var i = 0; i < methods.length; i++) {
      (function (name) {
        try {
          var m = cls[name];
          if (!m) return;
          var ovs = m.overloads;
          if (ovs && ovs.length > 0) {
            for (var j = 0; j < ovs.length; j++) {
              (function (ov) {
                try { ov.implementation = function () {}; } catch (e) {}
              })(ovs[j]);
            }
          } else {
            m.implementation = function () {};
          }
        } catch (e) {}
      })(methods[i]);
    }
    log(label + " suppressed");
  }

  neutralizeParitySymbols();

  try {
    Java.perform(function () {
      // ---------- Flutter (com.aheaditec.freerasp) ----------
      try {
        var TTH = Java.use("com.aheaditec.freerasp.handlers.TalsecThreatHandler");
        suppressAll(TTH, [
          "start", "stop", "attachListener", "detachListener",
          "suspendListener", "resumeListener", "attachEventSink", "detachEventSink"
        ], "Flutter TalsecThreatHandler");
      } catch (e) { log("Flutter TalsecThreatHandler not present"); }

      try {
        var TD = Java.use("com.aheaditec.freerasp.dispatchers.ThreatDispatcher");
        suppressAll(TD, ["dispatchThreat", "dispatchMalware", "send", "onPause", "onResume"],
          "Flutter ThreatDispatcher");
      } catch (e) {}

      try {
        var ESD = Java.use("com.aheaditec.freerasp.dispatchers.ExecutionStateDispatcher");
        suppressAll(ESD, ["dispatch", "onPause", "onResume"], "Flutter ExecutionStateDispatcher");
      } catch (e) {}

      try {
        var MCH = Java.use("com.aheaditec.freerasp.handlers.MethodCallHandler");
        if (MCH.onMethodCall) {
          MCH.onMethodCall.overloads.forEach(function (ov) {
            try {
              ov.implementation = function (call, result) {
                try {
                  if (call && String(call.method) === "start") {
                    result.success(null);
                    return;
                  }
                } catch (e) {}
                return ov.apply(this, arguments);
              };
            } catch (e) {}
          });
        }
      } catch (e) {}

      try {
        var PTH = Java.use("com.aheaditec.freerasp.handlers.PluginThreatHandler");
        // Object singleton methods may be on INSTANCE; hook known registration methods.
        suppressAll(PTH, ["registerListener", "unregisterListener"], "Flutter PluginThreatHandler");
      } catch (e) {}

      // ---------- React Native (com.freeraspreactnative) ----------
      try {
        var RN_PTH = Java.use("com.freeraspreactnative.PluginThreatHandler");
        suppressAll(RN_PTH, ["registerListener", "unregisterListener"], "RN PluginThreatHandler");
      } catch (e) {}
      try {
        var RN_TD = Java.use("com.freeraspreactnative.dispatchers.ThreatDispatcher");
        suppressAll(RN_TD, ["dispatchThreat", "dispatchMalware", "send", "onPause", "onResume"],
          "RN ThreatDispatcher");
      } catch (e) {}
      try {
        var RN_ESD = Java.use("com.freeraspreactnative.dispatchers.ExecutionStateDispatcher");
        suppressAll(RN_ESD, ["dispatch", "onPause", "onResume"], "RN ExecutionStateDispatcher");
      } catch (e) {}
      try {
        var RN_Module = Java.use("com.freeraspreactnative.FreeraspReactNativeModule");
        suppressAll(RN_Module, ["start", "addListener", "removeListeners"], "RN FreeraspReactNativeModule");
      } catch (e) {}

      // ---------- KMP (com.freeraspkmp) ----------
      try {
        var KMP = Java.use("com.freeraspkmp.api.FreeraspKMP");
        suppressAll(KMP, ["start", "emitEvent", "cleanup", "blockScreenCapture"],
          "KMP FreeraspKMP");
      } catch (e) {}
      try {
        var KMP_TH = Java.use("com.freeraspkmp.android.handlers.ThreatHandler");
        suppressAll(KMP_TH, [
          "onRootDetected", "onDebuggerDetected", "onHookDetected", "onMalwareDetected",
          "onEmulatorDetected", "onTamperDetected", "onAllChecksFinished"
        ], "KMP ThreatHandler");
      } catch (e) {}

      log("Flutter/RN/KMP framework bridges suppressed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
