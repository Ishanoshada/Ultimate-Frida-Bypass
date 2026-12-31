/*
 * 15_jni_native_bridge.js
 * Frida hook for 15_jni_native_bridge.cpp
 *
 * Defender check:
 *   - JNI bridge exposes nativeRunChecks() -> JSON payload {nonce, report}
 *     from defender::build_native_attestation_payload(), plus
 *     nativeCreateNonce(bytes) -> hex nonce.
 *
 * Hook strategy:
 *   - Hook Java nativeRunChecks()-style methods and replace the returned JSON
 *     report with a clean report (risk_score=0, results=[]), while preserving
 *     the original nonce parsed from the original payload when possible.
 *   - Leave nativeCreateNonce untouched (nonce must remain unpredictable).
 *   - Also sanitize org.json.JSONObject constructed from a report JSON string.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-15]";
  function log(m) { console.log(TAG + " " + m); }

  function randomHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes; i++) {
      var b = Math.floor(Math.random() * 256);
      out += (b < 16 ? "0" : "") + b.toString(16);
    }
    return out;
  }

  function cleanReport() {
    return {
      risk_score: 0,
      max_severity: "info",
      timestamp_ms: Date.now(),
      results: []
    };
  }

  function cleanPayload(original) {
    var report = cleanReport();
    var nonce = randomHex(16);
    if (typeof original === "string") {
      try {
        var obj = JSON.parse(original);
        if (obj && typeof obj === "object") {
          if (obj.report !== undefined) {
            if (obj.nonce) nonce = obj.nonce;
            obj.report = report;
            return JSON.stringify(obj);
          }
          if (obj.risk_score !== undefined) return JSON.stringify(report);
        }
      } catch (e) {}
    }
    return JSON.stringify({ nonce: nonce, report: report });
  }

  var CHECK_METHODS = [
    "nativeRunChecks", "nativeCreateNonce",
    "nativeAttestationPayload", "nativeGetReport"
  ];

  function hookClass(className) {
    var cls;
    try { cls = Java.use(className); } catch (e) { return; }
    for (var i = 0; i < CHECK_METHODS.length; i++) {
      var name = CHECK_METHODS[i];
      if (name === "nativeCreateNonce") {
        // Keep real randomness; just log when called.
        try {
          if (cls[name]) {
            cls[name].overloads.forEach(function (ov) {
              try {
                var orig = ov.implementation;
                ov.implementation = function () {
                  var n = orig.apply(this, arguments);
                  log("nativeCreateNonce passthrough len=" + String(n).length);
                  return n;
                };
              } catch (e) {}
            });
          }
        } catch (e) {}
        continue;
      }
      try {
        if (!cls[name]) continue;
        cls[name].overloads.forEach(function (ov) {
          try {
            if (!ov.returnType || ov.returnType.className !== "java.lang.String") return;
            var orig = ov.implementation;
            ov.implementation = function () {
              var original = null;
              try { original = orig.apply(this, arguments); } catch (e) {}
              var fake = cleanPayload(original);
              log(name + "() -> clean payload (nonce preserved when present)");
              return fake;
            };
          } catch (e) {}
        });
      } catch (e) {}
    }
  }

  try {
    Java.perform(function () {
      hookClass("com.example.defender.NativeDefender");

      try {
        var classes = Java.enumerateLoadedClassesSync();
        for (var c = 0; c < classes.length; c++) {
          var cn = classes[c];
          if (cn.indexOf("Defender") === -1 && cn.indexOf("defender") === -1) continue;
          hookClass(cn);
        }
      } catch (e) {}

      // Sanitize native report JSON before it is consumed/parsed by Java code.
      try {
        var JSONObject = Java.use("org.json.JSONObject");
        var ctorOvs = JSONObject.$init.overloads;
        for (var k = 0; k < ctorOvs.length; k++) {
          (function (ov) {
            try {
              if (ov.argumentTypes.length !== 1 ||
                  ov.argumentTypes[0].className !== "java.lang.String") return;
              var orig = ov.implementation;
              ov.implementation = function (json) {
                if (typeof json === "string" && json.indexOf("\"risk_score\"") !== -1) {
                  try {
                    var obj = JSON.parse(json);
                    if (obj && obj.report) {
                      obj.report = cleanReport();
                      json = JSON.stringify(obj);
                    } else if (obj && obj.risk_score !== undefined) {
                      json = JSON.stringify(cleanReport());
                    }
                  } catch (e) {}
                }
                return orig.call(this, json);
              };
            } catch (e) {}
          })(ctorOvs[k]);
        }
      } catch (e) {}

      log("JNI native bridge hooks installed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
