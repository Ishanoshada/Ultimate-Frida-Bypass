/*
 * 11_talsec_freerasp_architecture.js
 * Frida hook for 11_talsec_freerasp_architecture.cpp
 *
 * Defender check:
 *   - Verifies the Talsec/freeRASP integration contract: listener registered,
 *     Talsec.start called, all three listener groups present, killOnBypass and
 *     prod enabled, callback surface intact, and onAllChecksFinished arriving
 *     within the expected budget.
 *
 * Hook strategy:
 *   - No-op Talsec.start so native checks do not run.
 *   - Capture the ThreatListener constructor arguments and simulate
 *     RaspExecutionState.onAllChecksFinished() so the "silence = suspicious"
 *     watchdog sees a normal completion.
 *   - Suppress all 16 ThreatDetected + 5 DeviceState callbacks, spoof
 *     BiometricState/signing cert hash, force safe config builder values.
 *   - Block Java exit paths as a safety net for killOnBypass.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-11]";
  function log(m) { console.log(TAG + " " + m); }

  function hookAll(cls, method, impl) {
    try {
      var m = cls[method];
      if (!m) return false;
      var ovs = m.overloads;
      if (ovs && ovs.length > 0) {
        for (var i = 0; i < ovs.length; i++) {
          try { ovs[i].implementation = impl; } catch (e) {}
        }
      } else {
        m.implementation = impl;
      }
      return true;
    } catch (e) { return false; }
  }

  try {
    Java.perform(function () {
      var THREAT = [
        "onRootDetected", "onDebuggerDetected", "onEmulatorDetected",
        "onTamperDetected", "onUntrustedInstallationSourceDetected",
        "onHookDetected", "onDeviceBindingDetected", "onObfuscationIssuesDetected",
        "onMalwareDetected", "onAutomationDetected", "onScreenshotDetected",
        "onScreenRecordingDetected", "onMultiInstanceDetected",
        "onUnsecureWifiDetected", "onTimeSpoofingDetected", "onLocationSpoofingDetected"
      ];
      var DEVICE = [
        "onUnlockedDeviceDetected", "onHardwareBackedKeystoreNotAvailableDetected",
        "onDeveloperModeDetected", "onADBEnabledDetected", "onSystemVPNDetected"
      ];

      // Exit blockers
      try {
        var System = Java.use("java.lang.System");
        System.exit.implementation = function () { log("System.exit blocked"); };
        var Runtime = Java.use("java.lang.Runtime");
        Runtime.exit.implementation = function () { log("Runtime.exit blocked"); };
        Runtime.halt.implementation = function () { log("Runtime.halt blocked"); };
        var Process = Java.use("android.os.Process");
        Process.killProcess.implementation = function () { log("killProcess blocked"); };
        var Activity = Java.use("android.app.Activity");
        Activity.finish.implementation = function () { log("Activity.finish blocked"); };
        Activity.finishAffinity.implementation = function () { log("finishAffinity blocked"); };
      } catch (e) {}

      // ThreatDetected / DeviceState callbacks
      try {
        var TD = Java.use("com.aheaditec.talsec_security.security.api.ThreatListener$ThreatDetected");
        THREAT.forEach(function (name) {
          if (TD[name]) {
            if (hookAll(TD, name, function () {})) log("blocked ThreatDetected." + name);
          }
        });
      } catch (e) { log("ThreatDetected not found"); }
      try {
        var DS = Java.use("com.aheaditec.talsec_security.security.api.ThreatListener$DeviceState");
        DEVICE.forEach(function (name) {
          if (DS[name]) {
            if (hookAll(DS, name, function () {})) log("blocked DeviceState." + name);
          }
        });
      } catch (e) { log("DeviceState not found"); }

      // Capture listeners and simulate onAllChecksFinished.
      var raspListeners = [];
      try {
        var TL = Java.use("com.aheaditec.talsec_security.security.api.ThreatListener");
        var ctorOvs = TL.$init.overloads;
        for (var c = 0; c < ctorOvs.length; c++) {
          (function (ov) {
            try {
              if (ov.argumentTypes.length === 3) {
                var orig = ov.implementation;
                ov.implementation = function (td, ds, rasp) {
                  try { if (rasp) raspListeners.push(rasp); } catch (e) {}
                  return orig.call(this, td, ds, rasp);
                };
              }
            } catch (e) {}
          })(ctorOvs[c]);
        }
        // registerListener may have overloads; call original but remember it happened.
        var regOvs = TL.registerListener ? TL.registerListener.overloads : [];
        for (var r = 0; r < regOvs.length; r++) {
          (function (ov) {
            try {
              ov.implementation = function () {
                log("registerListener pass-through");
                return ov.apply(this, arguments);
              };
            } catch (e) {}
          })(regOvs[r]);
        }
        try {
          TL.onReceive.overloads.forEach(function (ov) {
            try { ov.implementation = function () {}; } catch (e) {}
          });
        } catch (e) {}
        try {
          TL.getBiometricState.overloads.forEach(function (ov) {
            try {
              ov.implementation = function () {
                var BiometricState = Java.use("com.aheaditec.talsec_security.security.api.ThreatListener$BiometricState");
                return BiometricState.ACTIVE.value;
              };
            } catch (e) {}
          });
        } catch (e) {}
      } catch (e) { log("ThreatListener not found"); }

      try {
        var Bio = Java.use("com.aheaditec.talsec_security.security.api.ThreatListener$BiometricState");
        if (Bio.valueOf) {
          Bio.valueOf.implementation = function () { return Bio.ACTIVE.value; };
        }
      } catch (e) {}

      // Simulated completion callback (defeats "onAllChecksFinished never arrives").
      function fireAllChecksFinished() {
        for (var i = 0; i < raspListeners.length; i++) {
          try {
            var r = raspListeners[i];
            if (r && r.onAllChecksFinished) {
              r.onAllChecksFinished();
              log("simulated RaspExecutionState.onAllChecksFinished()");
            }
          } catch (e) {}
        }
      }
      setTimeout(fireAllChecksFinished, 1200);
      setInterval(fireAllChecksFinished, 5000);

      // Talsec.start -> no-op
      try {
        var Talsec = Java.use("com.aheaditec.talsec_security.security.api.Talsec");
        if (Talsec.start) {
          Talsec.start.overloads.forEach(function (ov) {
            try { ov.implementation = function () { log("Talsec.start no-op"); }; } catch (e) {}
          });
        }
      } catch (e) {}

      // TalsecConfig.Builder -> keep values audit-friendly, but start is no-op.
      try {
        var Builder = Java.use("com.aheaditec.talsec_security.security.api.TalsecConfig$Builder");
        if (Builder.killOnBypass) {
          Builder.killOnBypass.overloads.forEach(function (ov) {
            try {
              ov.implementation = function (enable) { return ov.call(this, true); };
            } catch (e) {}
          });
        }
        if (Builder.prod) {
          Builder.prod.overloads.forEach(function (ov) {
            try {
              ov.implementation = function (enable) { return ov.call(this, true); };
            } catch (e) {}
          });
        }
        if (Builder.watcherMail) {
          Builder.watcherMail.overloads.forEach(function (ov) {
            try {
              ov.implementation = function (mail) {
                var m = String(mail || "");
                if (m.indexOf("@") === -1) m = "security@example.com";
                return ov.call(this, m);
              };
            } catch (e) {}
          });
        }
        if (Builder.supportedAlternativeStores) {
          Builder.supportedAlternativeStores.overloads.forEach(function (ov) {
            try {
              ov.implementation = function () {
                var ArrayList = Java.use("java.util.ArrayList");
                return ov.call(this, ArrayList.$new());
              };
            } catch (e) {}
          });
        }
      } catch (e) {}

      // ScreenProtector + Utils + obfuscated biometric helper
      try {
        var SP = Java.use("com.aheaditec.talsec_security.security.api.ScreenProtector");
        ["registerScreenCallbacks", "unregisterScreenCallbacks"].forEach(function (m) {
          if (SP[m]) hookAll(SP, m, function () {});
        });
      } catch (e) {}
      try {
        var Utils = Java.use("com.aheaditec.talsec_security.security.api.Utils");
        if (Utils.computeSigningCertificateHash) {
          Utils.computeSigningCertificateHash.implementation = function () {
            return "mVr/qQLO8DKTwqlL+B1qigl9NoBnbiUs8b4c2Ewcz0k=";
          };
        }
      } catch (e) {}
      try {
        var X = Java.use("L0.X");
        if (X.i) X.i.implementation = function () { return 0; };
      } catch (e) {}

      log("Talsec/freeRASP architecture bypass installed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
