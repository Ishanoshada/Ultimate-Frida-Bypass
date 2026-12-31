/*
 * 23_pairip_license_integrity.js
 * Frida hook for 23_pairip_license_integrity.cpp
 *
 * Targets PairIP LicenseClient:
 *   - handleError() -> no-op
 *   - connectToLicensingService() -> no-op (never connects)
 *   - performLocalInstallerCheck() -> true
 * Also hooks common license state getters if present.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-23]";
  function log(m) { console.log(TAG + " " + m); }

  function hookMethod(cls, method, impl) {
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

  var hooked = false;
  var attempts = 0;

  function tryHook() {
    if (hooked) return;
    try {
      Java.perform(function () {
        if (hooked) return;
        var LC;
        try { LC = Java.use("com.pairip.licensecheck.LicenseClient"); } catch (e) { return; }

        hookMethod(LC, "handleError", function () {
          log("LicenseClient.handleError() suppressed");
        });
        hookMethod(LC, "connectToLicensingService", function () {
          log("LicenseClient.connectToLicensingService() skipped");
        });
        hookMethod(LC, "performLocalInstallerCheck", function () {
          log("LicenseClient.performLocalInstallerCheck() -> true");
          return true;
        });

        // Optional license state accessors seen in some PairIP versions.
        hookMethod(LC, "isLicenseValid", function () { return true; });
        hookMethod(LC, "checkLicense", function () { return true; });
        hookMethod(LC, "verifyLicense", function () { return true; });

        hooked = true;
        log("PairIP LicenseClient hooked after " + attempts + " attempt(s)");
      });
    } catch (e) {}
  }

  try {
    Java.perform(function () { tryHook(); });
    if (!hooked) {
      var timer = setInterval(function () {
        attempts++;
        tryHook();
        if (hooked || attempts > 120) clearInterval(timer);
      }, 50);
    }
    log("PairIP license bypass armed");
  } catch (e) {
    log("Java unavailable: " + e);
  }
})();
