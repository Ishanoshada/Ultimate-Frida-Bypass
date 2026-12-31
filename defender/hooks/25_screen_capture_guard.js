/*
 * 25_screen_capture_guard.js
 * Frida hook for 25_screen_capture_guard.cpp
 *
 * Targets:
 *   - Forces FLAG_SECURE (0x2000) on Window.setFlags/addFlags and strips it
 *     from clearFlags so the display security policy sees secure_flag_set.
 *   - MediaProjectionManager.createScreenCaptureIntent() -> null.
 *   - DisplayManager.createVirtualDisplay() overloads -> null (blocks virtual
 *     display capture paths).
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-25]";
  function log(m) { console.log(TAG + " " + m); }

  var FLAG_SECURE = 0x2000;

  try {
    Java.perform(function () {
      // Window flags
      try {
        var Window = Java.use("android.view.Window");
        if (Window.setFlags) {
          Window.setFlags.overloads.forEach(function (ov) {
            try {
              var orig = ov.implementation;
              ov.implementation = function (flags, mask) {
                return orig.call(this, (flags | FLAG_SECURE), (mask | FLAG_SECURE));
              };
            } catch (e) {}
          });
        }
        if (Window.addFlags) {
          Window.addFlags.overloads.forEach(function (ov) {
            try {
              var orig = ov.implementation;
              ov.implementation = function (flags) {
                return orig.call(this, (flags | FLAG_SECURE));
              };
            } catch (e) {}
          });
        }
        if (Window.clearFlags) {
          Window.clearFlags.overloads.forEach(function (ov) {
            try {
              var orig = ov.implementation;
              ov.implementation = function (flags) {
                return orig.call(this, (flags & ~FLAG_SECURE));
              };
            } catch (e) {}
          });
        }
      } catch (e) { log("Window hook failed: " + e); }

      // Also catch LayoutParams flags assignments on the active window.
      try {
        var Activity = Java.use("android.app.Activity");
        if (Activity.getWindow) {
          Activity.getWindow.overloads.forEach(function (ov) {
            try {
              var orig = ov.implementation;
              ov.implementation = function () {
                var w = orig.apply(this, arguments);
                try { if (w) w.addFlags(FLAG_SECURE); } catch (e) {}
                return w;
              };
            } catch (e) {}
          });
        }
      } catch (e) {}

      // Block MediaProjection capture intent.
      try {
        var MPM = Java.use("android.media.projection.MediaProjectionManager");
        if (MPM.createScreenCaptureIntent) {
          MPM.createScreenCaptureIntent.overloads.forEach(function (ov) {
            try {
              ov.implementation = function () {
                log("createScreenCaptureIntent() -> null");
                return null;
              };
            } catch (e) {}
          });
        }
      } catch (e) {}

      // Block virtual display creation used by capture/recording paths.
      try {
        var DM = Java.use("android.hardware.display.DisplayManager");
        if (DM.createVirtualDisplay) {
          DM.createVirtualDisplay.overloads.forEach(function (ov) {
            try {
              ov.implementation = function () {
                log("createVirtualDisplay() -> null");
                return null;
              };
            } catch (e) {}
          });
        }
      } catch (e) {}

      log("screen capture guard hooks installed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
