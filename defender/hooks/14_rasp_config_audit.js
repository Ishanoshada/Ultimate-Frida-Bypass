/*
 * 14_rasp_config_audit.js
 * Frida hook for 14_rasp_config_audit.cpp
 *
 * Defender check:
 *   - Audits TalsecConfig: build-time package constant, base64 SHA-256 cert
 *     pin (32 decoded bytes), valid watcher email, prod=true,
 *     killOnBypass=true, <=2 alternative stores.
 *
 * Hook strategy:
 *   - Force TalsecConfig$Builder setters to audit-passing values:
 *     killOnBypass(true), prod(true), valid watcherMail, empty alternative
 *     stores list. Constructor package/cert values are left to the app, but
 *     invalid cert hash strings are normalized to a valid 32-byte base64 hash.
 *   - Spoof Utils.computeSigningCertificateHash() as well.
 *   - Java killOnBypass side effects are neutralized by 11's exit blockers.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-14]";
  function log(m) { console.log(TAG + " " + m); }

  var VALID_PIN = "mVr/qQLO8DKTwqlL+B1qigl9NoBnbiUs8b4c2Ewcz0k=";

  function hookAllOvs(cls, method, impl) {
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
      try {
        var Builder = Java.use("com.aheaditec.talsec_security.security.api.TalsecConfig$Builder");
        hookAllOvs(Builder, "killOnBypass", function (enable) { return this.killOnBypass(true); });
        hookAllOvs(Builder, "prod", function (enable) { return this.prod(true); });
        hookAllOvs(Builder, "watcherMail", function (mail) {
          var m = String(mail || "");
          if (m.indexOf("@") === -1 || m.indexOf(" ") !== -1) m = "security@example.com";
          return this.watcherMail(m);
        });
        hookAllOvs(Builder, "supportedAlternativeStores", function () {
          var ArrayList = Java.use("java.util.ArrayList");
          return this.supportedAlternativeStores(ArrayList.$new());
        });

        // Normalize invalid cert hashes passed to the builder constructor.
        var ctorOvs = Builder.$init.overloads;
        for (var i = 0; i < ctorOvs.length; i++) {
          (function (ov) {
            try {
              if (ov.argumentTypes.length < 2) return;
              var t1 = ov.argumentTypes[1];
              if (t1.className === "java.lang.String") {
                var orig = ov.implementation;
                ov.implementation = function (pkg, cert) {
                  if (!cert || String(cert).length < 20) cert = VALID_PIN;
                  return orig.call(this, pkg, cert);
                };
              } else if (t1.className.indexOf("java.util.List") !== -1 ||
                         t1.className.indexOf("java.lang.String[]") !== -1) {
                var orig2 = ov.implementation;
                ov.implementation = function (pkg, certs) {
                  var ok = false;
                  try {
                    if (certs) {
                      if (Array.isArray(certs)) ok = certs.length > 0 && String(certs[0]).length >= 40;
                      else if (certs.size && certs.size() > 0) ok = String(certs.get(0)).length >= 40;
                    }
                  } catch (e) {}
                  if (!ok) {
                    try {
                      if (Array.isArray(certs) || t1.className.indexOf("[]") !== -1) {
                        certs = Java.array("java.lang.String", [VALID_PIN]);
                      } else {
                        var ArrayList = Java.use("java.util.ArrayList");
                        var list = ArrayList.$new();
                        list.add(VALID_PIN);
                        certs = list;
                      }
                    } catch (e) {}
                  }
                  return orig2.call(this, pkg, certs);
                };
              }
            } catch (e) {}
          })(ctorOvs[i]);
        }
        log("TalsecConfig.Builder forced to audit-passing values");
      } catch (e) {
        log("TalsecConfig.Builder not found: " + e);
      }

      try {
        var Utils = Java.use("com.aheaditec.talsec_security.security.api.Utils");
        if (Utils.computeSigningCertificateHash) {
          Utils.computeSigningCertificateHash.implementation = function () { return VALID_PIN; };
        }
      } catch (e) {}

      // TalsecConfig getters/fields if inspected from Java
      try {
        var Config = Java.use("com.aheaditec.talsec_security.security.api.TalsecConfig");
        var fields = Config.class.getDeclaredFields();
        for (var f = 0; f < fields.length; f++) {
          try {
            var fn = fields[f].getName().toLowerCase();
            if (fn.indexOf("kill") !== -1 || fn.indexOf("prod") !== -1) {
              fields[f].setAccessible(true);
            }
          } catch (e) {}
        }
      } catch (e) {}

      log("RASP config audit bypass installed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
