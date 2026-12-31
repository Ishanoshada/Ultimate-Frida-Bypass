/*
 * 10_runtime_self_protection.js
 * Frida hook for 10_runtime_self_protection.cpp
 *
 * Defender check:
 *   - run_all_checks() aggregates all native checks into an AttestationReport
 *     with risk_score/max_severity/results, serialized by report_to_json().
 *
 * Hook strategy:
 *   - Hook Java JNI wrappers returning the attestation payload/report
 *     (nativeRunChecks, runAllChecks, reportToJson, buildNativeAttestationPayload)
 *     and replace the returned JSON with a clean report while preserving the
 *     original nonce when present.
 *   - Only string-returning methods are replaced; nativeCreateNonce is left
 *     untouched (the nonce must stay unpredictable for server checks).
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-10]";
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
          if (obj.risk_score !== undefined) {
            return JSON.stringify(report);
          }
        }
      } catch (e) {}
    }
    return JSON.stringify({ nonce: nonce, report: report });
  }

  var TARGET_METHODS = [
    "nativeRunChecks", "runAllChecks", "reportToJson",
    "buildNativeAttestationPayload", "nativeAttestationPayload",
    "getAttestationReport", "getRiskReport", "runChecks"
  ];

  function hookClass(className) {
    var cls;
    try { cls = Java.use(className); } catch (e) { return; }
    var methods = TARGET_METHODS;
    for (var i = 0; i < methods.length; i++) {
      var name = methods[i];
      try {
        if (!cls[name]) continue;
        var ovs = cls[name].overloads;
        if (!ovs) continue;
        for (var j = 0; j < ovs.length; j++) {
          (function (ov, methodName) {
            try {
              if (!ov.returnType || ov.returnType.className !== "java.lang.String") return;
              ov.implementation = function () {
                var original = null;
                try { original = ov.apply(this, arguments); } catch (e) {}
                var fake = cleanPayload(original);
                log(methodName + "() -> clean attestation payload");
                return fake;
              };
            } catch (e) {}
          })(ovs[j], name);
        }
      } catch (e) {}
    }
  }

  try {
    Java.perform(function () {
      hookClass("com.example.defender.NativeDefender");

      // Best effort: discover any loaded class exposing nativeRunChecks().
      try {
        var classes = Java.enumerateLoadedClassesSync();
        for (var c = 0; c < classes.length; c++) {
          var cn = classes[c];
          if (cn.indexOf("Defender") === -1 && cn.indexOf("defender") === -1 &&
              cn.indexOf("Attestation") === -1 && cn.indexOf("Integrity") === -1) {
            continue;
          }
          hookClass(cn);
        }
      } catch (e) {}

      // Optionally hook JSON string consumers if they expose a clean static helper.
      try {
        var JSONObject = Java.use("org.json.JSONObject");
        var ctorOvs = JSONObject.$init.overloads;
        for (var k = 0; k < ctorOvs.length; k++) {
          (function (ov) {
            try {
              if (ov.argumentTypes.length !== 1 ||
                  ov.argumentTypes[0].className !== "java.lang.String") return;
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
                return ov.call(this, json);
              };
            } catch (e) {}
          })(ctorOvs[k]);
        }
      } catch (e) {}

      log("java attestation report hooks installed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
