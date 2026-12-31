/*
 * 16_developer_options_detection.js
 * Frida hook for 16_developer_options_detection.cpp
 *
 * Targets:
 *   - __system_property_get developer/ADB/build properties.
 *   - /sys/class/android_usb/android0/{state,functions} raw reads.
 *   - /proc/cmdline androidboot.force_normal_boot token.
 *   - Java Settings.Secure / Settings.Global getInt/getString (Part 2).
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-16]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var SPOOF = {
    "ro.debuggable": "0",
    "ro.build.type": "user",
    "ro.build.tags": "release-keys",
    "ro.adb.secure": "1",
    "service.adb.root": "0",
    "persist.sys.usb.config": "mtp"
  };

  function isSensitivePath(path) {
    if (!path) return false;
    if (path === "/sys/class/android_usb/android0/state" ||
        path === "/sys/class/android_usb/android0/functions" ||
        path === "/proc/cmdline") return true;
    return false;
  }

  function sanitize(s, path) {
    if (path === "/proc/cmdline") {
      return s.replace(/androidboot\.force_normal_boot=0/g, "androidboot.force_normal_boot=1");
    }
    // USB sysfs: scrub "adb" and "CONNECTED" markers.
    var low = s.toLowerCase();
    var kws = ["adb", "connected"];
    for (var k = 0; k < kws.length; k++) {
      var kw = kws[k];
      var idx = low.indexOf(kw);
      while (idx !== -1) {
        var repl = "";
        for (var i = 0; i < kw.length; i++) repl += "x";
        s = s.substring(0, idx) + repl + s.substring(idx + kw.length);
        low = s.toLowerCase();
        idx = low.indexOf(kw, idx + kw.length);
      }
    }
    return s;
  }

  function scrubBuffer(buf, len, path) {
    if (!buf || len <= 0) return;
    try {
      var raw = buf.readByteArray(len);
      if (!raw) return;
      var arr = new Uint8Array(raw);
      var s = "";
      for (var i = 0; i < len; i++) s += String.fromCharCode(arr[i]);
      var out = sanitize(s, path);
      if (out === s) return;
      for (var j = 0; j < len && j < out.length; j++) {
        var c = out.charCodeAt(j) & 0xff;
        if (c !== arr[j]) buf.add(j).writeU8(c);
      }
    } catch (e) {}
  }

  function hookProps() {
    var p = findExport("__system_property_get");
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.val = null;
        try {
          var key = args[0].readUtf8String();
          if (key && Object.prototype.hasOwnProperty.call(SPOOF, key)) {
            this.val = SPOOF[key];
            this.buf = args[1];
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

  var fdMeta = {}, fileMeta = {};

  function hookOpen(name, pathIndex) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = null;
        try {
          var path = args[pathIndex].readUtf8String();
          if (isSensitivePath(path)) this.meta = { path: path };
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try { var fd = retval.toInt32(); if (fd >= 0) fdMeta[fd] = this.meta; } catch (e) {}
      }
    });
  }

  function hookFopen(name) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = null;
        try { var path = args[0].readUtf8String(); if (isSensitivePath(path)) this.meta = { path: path }; } catch (e) {}
      },
      onLeave: function (retval) {
        if (this.meta && !retval.isNull()) fileMeta[retval.toString()] = this.meta;
      }
    });
  }

  function hookRead(name) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = fdMeta[args[0].toInt32()] || null;
        this.buf = args[1]; this.count = args[2].toInt32();
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try { var n = retval.toInt32(); if (n > 0) scrubBuffer(this.buf, Math.min(this.count, n), this.meta.path); } catch (e) {}
      }
    });
  }

  function hookFgets(name) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) { this.buf = args[0]; this.meta = fileMeta[args[2].toString()] || null; },
      onLeave: function (retval) {
        if (retval.isNull() || !this.meta) return;
        try { var s = this.buf.readCString(); if (s) scrubBuffer(this.buf, s.length, this.meta.path); } catch (e) {}
      }
    });
  }

  var NR = ({
    arm64: { read: 63, openat: 56, close: 57, pread64: 17 },
    arm: { read: 3, open: 5, openat: 322, close: 6, pread64: 180 },
    x64: { read: 0, open: 2, openat: 257, close: 3, pread64: 17 },
    ia32: { read: 3, open: 5, openat: 295, close: 6, pread64: 180 }
  }[Process.arch] || {});

  function hookSyscall() {
    var p = findExport("syscall");
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.mode = null; this.meta = null; this.buf = null; this.count = 0;
        try {
          var nr = args[0].toInt32();
          if (nr === NR.openat) {
            var path = args[1].readUtf8String();
            if (isSensitivePath(path)) { this.mode = "open"; this.meta = { path: path }; }
          } else if (nr === NR.open) {
            var path2 = args[0].readUtf8String();
            if (isSensitivePath(path2)) { this.mode = "open"; this.meta = { path: path2 }; }
          } else if (nr === NR.read || nr === NR.pread64) {
            var m = fdMeta[args[0].toInt32()];
            if (m) { this.mode = "read"; this.meta = m; this.buf = args[1]; this.count = args[2].toInt32(); }
          } else if (nr === NR.close) delete fdMeta[args[0].toInt32()];
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try {
          var n = retval.toInt32();
          if (this.mode === "open") { if (n >= 0) fdMeta[n] = this.meta; }
          else if (this.mode === "read" && n > 0) scrubBuffer(this.buf, Math.min(this.count, n), this.meta.path);
        } catch (e) {}
      }
    });
  }

  hookProps();
  hookOpen("open", 0); hookOpen("open64", 0); hookOpen("openat", 1);
  hookFopen("fopen"); hookFopen("fopen64");
  hookRead("read"); hookRead("pread"); hookRead("pread64");
  hookFgets("fgets"); hookSyscall();
  log("native developer/ADB properties + sysfs sanitizer installed");

  try {
    Java.perform(function () {
      var classes = ["android.provider.Settings$Global", "android.provider.Settings$Secure"];
      classes.forEach(function (cn) {
        try {
          var cls = Java.use(cn);
          ["getInt", "getString"].forEach(function (method) {
            try {
              var m = cls[method];
              if (!m) return;
              m.overloads.forEach(function (ov) {
                try {
                  if (ov.argumentTypes.length < 2 ||
                      ov.argumentTypes[1].className !== "java.lang.String") return;
                  var orig = ov.implementation;
                  ov.implementation = function () {
                    var name = arguments[1];
                    if (name === "development_settings_enabled") {
                      return method === "getInt" ? 0 : "0";
                    }
                    if (name === "adb_enabled") {
                      return method === "getInt" ? 0 : "0";
                    }
                    return orig.apply(this, arguments);
                  };
                } catch (e) {}
              });
            } catch (e) {}
          });
        } catch (e) {}
      });
      log("java Settings developer/ADB hooks installed");
    });
  } catch (e) { log("Java hooks skipped: " + e); }
})();
