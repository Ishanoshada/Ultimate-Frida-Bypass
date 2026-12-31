/*
 * 24_crashlytics_telemetry_integrity.js
 * Frida hook for 24_crashlytics_telemetry_integrity.cpp
 *
 * Targets:
 *   - Firebase Crashlytics CommonUtils isRooted/isEmulator/isDebuggerAttached,
 *     getDeviceModel/getDeviceId.
 *   - Native ground-truth signals used by the defender check: root/emulator
 *     path probes, __system_property_get, /proc/self/status TracerPid.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-24]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var SPOOF = {
    "ro.debuggable": "0",
    "ro.kernel.qemu": "0",
    "ro.build.fingerprint": "samsung/beyond1lte/beyond1:10/QP1A.190711.020/G973FXXU3ASG8:user/release-keys",
    "ro.hardware": "qcom",
    "ro.product.model": "SM-G973F"
  };
  var BLOCKED_PATHS = [
    "/system/bin/su", "/system/xbin/su", "/sbin/su",
    "/data/adb/magisk", "/sbin/magisk", "/data/adb/ksu", "/data/adb/ap",
    "/dev/qemu_pipe", "/dev/goldfish_pipe", "/sys/qemu_trace"
  ];
  function isBlocked(path) {
    if (!path) return false;
    for (var i = 0; i < BLOCKED_PATHS.length; i++) {
      if (path === BLOCKED_PATHS[i] || path.indexOf(BLOCKED_PATHS[i] + "/") === 0) return true;
    }
    return false;
  }
  function isStatus(path) {
    return /^\/proc\/(self|\d+|thread-self)\/status$/.test(path) ||
           /^\/proc\/(self|\d+|thread-self)\/task\/[^/]+\/status$/.test(path);
  }

  function hookProps() {
    var p = findExport("__system_property_get"); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.val = null;
        try {
          var key = args[0].readUtf8String();
          if (key && Object.prototype.hasOwnProperty.call(SPOOF, key)) {
            this.val = SPOOF[key]; this.buf = args[1];
          }
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (this.val === null) return;
        try {
          if (!this.buf.isNull()) {
            this.buf.writeUtf8String(this.val);
            retval.replace(ptr(this.val.length));
          } else retval.replace(ptr(0));
        } catch (e) {}
      }
    });
  }

  function sanitizeStatus(s) {
    return s.replace(/TracerPid:[ \t]*\d+/g, function (m) {
      var base = "TracerPid:\t0";
      if (m.length <= base.length) return base.substring(0, m.length);
      return base + new Array(m.length - base.length + 1).join(" ");
    });
  }
  function scrubBuffer(buf, len) {
    if (!buf || len <= 0) return;
    try {
      var raw = buf.readByteArray(len);
      if (!raw) return;
      var arr = new Uint8Array(raw);
      var s = "";
      for (var i = 0; i < len; i++) s += String.fromCharCode(arr[i]);
      var out = sanitizeStatus(s);
      if (out === s) return;
      for (var j = 0; j < len && j < out.length; j++) {
        var c = out.charCodeAt(j) & 0xff;
        if (c !== arr[j]) buf.add(j).writeU8(c);
      }
    } catch (e) {}
  }

  var fdMeta = {};

  function hookPathRedirect(name, pathIndex) {
    var p = findExport(name); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        try {
          var path = args[pathIndex].readUtf8String();
          if (isBlocked(path)) args[pathIndex] = Memory.allocUtf8String("/nonexistent/defender-blocked");
        } catch (e) {}
      }
    });
  }

  function hookOpen(name, pathIndex) {
    var p = findExport(name); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = null;
        try {
          var path = args[pathIndex].readUtf8String();
          if (isBlocked(path)) {
            args[pathIndex] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            return;
          }
          if (isStatus(path)) this.meta = { path: path };
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try { var fd = retval.toInt32(); if (fd >= 0) fdMeta[fd] = this.meta; } catch (e) {}
      }
    });
  }

  function hookRead(name) {
    var p = findExport(name); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = fdMeta[args[0].toInt32()] || null;
        this.buf = args[1]; this.count = args[2].toInt32();
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try { var n = retval.toInt32(); if (n > 0) scrubBuffer(this.buf, Math.min(this.count, n)); } catch (e) {}
      }
    });
  }

  hookProps();
  hookPathRedirect("access", 0);
  hookPathRedirect("faccessat", 1);
  hookPathRedirect("stat", 0);
  hookPathRedirect("lstat", 0);
  hookOpen("open", 0); hookOpen("open64", 0); hookOpen("openat", 1);
  hookRead("read"); hookRead("pread64");
  log("native root/emulator/debugger truth sanitizer installed");

  try {
    Java.perform(function () {
      try {
        var CommonUtils = Java.use("com.google.firebase.crashlytics.internal.common.CommonUtils");
        ["isRooted", "isEmulator", "isDebuggerAttached"].forEach(function (name) {
          try {
            var m = CommonUtils[name];
            if (!m) return;
            m.overloads.forEach(function (ov) {
              try { ov.implementation = function () { return false; }; } catch (e) {}
            });
          } catch (e) {}
        });
        try {
          CommonUtils.getDeviceModel.overloads.forEach(function (ov) {
            try { ov.implementation = function () { return "SM-G973F"; }; } catch (e) {}
          });
        } catch (e) {}
        try {
          CommonUtils.getDeviceId.overloads.forEach(function (ov) {
            try { ov.implementation = function () { return "000000000000000"; }; } catch (e) {}
          });
        } catch (e) {}
        log("Firebase Crashlytics CommonUtils hooks installed");
      } catch (e) { log("CommonUtils not found: " + e); }
    });
  } catch (e) { log("Java hooks skipped: " + e); }
})();
