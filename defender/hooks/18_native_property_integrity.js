/*
 * 18_native_property_integrity.js
 * Frida hook for 18_native_property_integrity.cpp
 *
 * Targets:
 *   - __system_property_get spoofing for tracked build/identity keys.
 *   - build.prop file reads (/system, /vendor, /product, /odm, /system_ext):
 *     rewrite tracked key lines to match spoofed values, or comment them out
 *     when they cannot fit in the same buffer length.
 *   - /proc/cmdline androidboot.* tokens: rewrite to match spoofed values or
 *     break the token key when length is insufficient.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-18]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var SPOOF = {
    "ro.build.fingerprint": "samsung/beyond1lte/beyond1:10/QP1A.190711.020/G973FXXU3ASG8:user/release-keys",
    "ro.product.model": "SM-G973F",
    "ro.product.brand": "samsung",
    "ro.product.device": "beyond1",
    "ro.hardware": "qcom",
    "ro.build.type": "user",
    "ro.build.tags": "release-keys",
    "ro.debuggable": "0",
    "ro.secure": "1",
    "ro.boot.verifiedbootstate": "green",
    "ro.boot.flash.locked": "1",
    "ro.build.version.release": "10"
  };

  var BUILD_PROPS = [
    "/system/build.prop", "/vendor/build.prop", "/system/vendor/build.prop",
    "/product/build.prop", "/odm/etc/build.prop", "/odm/build.prop",
    "/system_ext/build.prop"
  ];

  function isSensitive(path) {
    if (!path) return false;
    if (path === "/proc/cmdline") return true;
    return BUILD_PROPS.indexOf(path) !== -1;
  }

  function padTo(s, len) {
    if (s.length > len) return s.substring(0, len);
    while (s.length < len) s += " ";
    return s;
  }

  function sanitizeBuildProp(s) {
    return s.replace(/^([ \t]*)([A-Za-z0-9_.-]+)=([^\r\n]*)/gm, function (full, lead, key, value) {
      if (!Object.prototype.hasOwnProperty.call(SPOOF, key)) return full;
      var lineLen = full.length;
      var newLine = lead + key + "=" + SPOOF[key];
      if (newLine.length <= lineLen) return padTo(newLine, lineLen);
      // Cannot fit: comment out line so defender skips comparison.
      return padTo(lead + "#" + key + "=" + value, lineLen);
    });
  }

  function sanitizeCmdline(s) {
    // Keep total length unchanged by operating token by token and padding tail.
    var tokens = s.split(" ");
    for (var i = 0; i < tokens.length; i++) {
      var tok = tokens[i];
      if (tok.indexOf("androidboot.") !== 0) continue;
      var eq = tok.indexOf("=");
      if (eq === -1) continue;
      var key = "ro.boot." + tok.substring(11, eq);
      if (!Object.prototype.hasOwnProperty.call(SPOOF, key)) continue;
      var newTok = "androidboot." + tok.substring(11, eq) + "=" + SPOOF[key];
      if (newTok.length <= tok.length) {
        tokens[i] = padTo(newTok, tok.length);
      } else {
        // Break prefix so parser ignores this androidboot token.
        tokens[i] = "x" + tok.substring(1);
      }
    }
    var out = tokens.join(" ");
    if (out.length < s.length) out = padTo(out, s.length);
    return out.substring(0, Math.max(out.length, s.length));
  }

  function sanitize(s, path) {
    if (path === "/proc/cmdline") return sanitizeCmdline(s);
    return sanitizeBuildProp(s);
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
      if (out.length > len) out = out.substring(0, len);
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

  var fdMeta = {}, fileMeta = {};

  function hookOpen(name, pathIndex) {
    var p = findExport(name); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = null;
        try { var path = args[pathIndex].readUtf8String(); if (isSensitive(path)) this.meta = { path: path }; } catch (e) {}
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try { var fd = retval.toInt32(); if (fd >= 0) fdMeta[fd] = this.meta; } catch (e) {}
      }
    });
  }
  function hookFopen(name) {
    var p = findExport(name); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = null;
        try { var path = args[0].readUtf8String(); if (isSensitive(path)) this.meta = { path: path }; } catch (e) {}
      },
      onLeave: function (retval) { if (this.meta && !retval.isNull()) fileMeta[retval.toString()] = this.meta; }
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
        try { var n = retval.toInt32(); if (n > 0) scrubBuffer(this.buf, Math.min(this.count, n), this.meta.path); } catch (e) {}
      }
    });
  }
  function hookReadv(name) {
    var p = findExport(name); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = fdMeta[args[0].toInt32()] || null;
        this.iov = args[1]; this.iovcnt = args[2].toInt32();
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try {
          if (retval.toInt32() <= 0) return;
          var ps = Process.pointerSize;
          for (var i = 0; i < this.iovcnt; i++) {
            var base = this.iov.add(i * 2 * ps);
            var ptr2 = base.readPointer();
            var len = ps === 8 ? base.add(ps).readU64().toNumber() : base.add(ps).readU32();
            if (len > 0) scrubBuffer(ptr2, len, this.meta.path);
          }
        } catch (e) {}
      }
    });
  }
  function hookFgets(name) {
    var p = findExport(name); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) { this.buf = args[0]; this.meta = fileMeta[args[2].toString()] || null; },
      onLeave: function (retval) {
        if (retval.isNull() || !this.meta) return;
        try { var s = this.buf.readCString(); if (s) scrubBuffer(this.buf, s.length, this.meta.path); } catch (e) {}
      }
    });
  }

  var NR = ({
    arm64: { read: 63, openat: 56, close: 57, pread64: 17, readv: 65 },
    arm: { read: 3, open: 5, openat: 322, close: 6, pread64: 180, readv: 145 },
    x64: { read: 0, open: 2, openat: 257, close: 3, pread64: 17, readv: 19 },
    ia32: { read: 3, open: 5, openat: 295, close: 6, pread64: 180, readv: 145 }
  }[Process.arch] || {});

  function hookSyscall() {
    var p = findExport("syscall"); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.mode = null; this.meta = null; this.buf = null; this.count = 0; this.iov = null; this.iovcnt = 0;
        try {
          var nr = args[0].toInt32();
          if (nr === NR.openat) {
            var path = args[1].readUtf8String();
            if (isSensitive(path)) { this.mode = "open"; this.meta = { path: path }; }
          } else if (nr === NR.open) {
            var path2 = args[0].readUtf8String();
            if (isSensitive(path2)) { this.mode = "open"; this.meta = { path: path2 }; }
          } else if (nr === NR.read || nr === NR.pread64) {
            var m = fdMeta[args[0].toInt32()];
            if (m) { this.mode = "read"; this.meta = m; this.buf = args[1]; this.count = args[2].toInt32(); }
          } else if (nr === NR.readv) {
            var m2 = fdMeta[args[0].toInt32()];
            if (m2) { this.mode = "readv"; this.meta = m2; this.iov = args[1]; this.iovcnt = args[2].toInt32(); }
          } else if (nr === NR.close) delete fdMeta[args[0].toInt32()];
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try {
          var n = retval.toInt32();
          if (this.mode === "open") { if (n >= 0) fdMeta[n] = this.meta; }
          else if (this.mode === "read" && n > 0) scrubBuffer(this.buf, Math.min(this.count, n), this.meta.path);
          else if (this.mode === "readv" && n > 0) {
            var ps = Process.pointerSize;
            for (var i = 0; i < this.iovcnt; i++) {
              var base = this.iov.add(i * 2 * ps);
              var ptr2 = base.readPointer();
              var len = ps === 8 ? base.add(ps).readU64().toNumber() : base.add(ps).readU32();
              if (len > 0) scrubBuffer(ptr2, len, this.meta.path);
            }
          }
        } catch (e) {}
      }
    });
  }

  hookProps();
  hookOpen("open", 0); hookOpen("open64", 0); hookOpen("openat", 1);
  hookFopen("fopen"); hookFopen("fopen64");
  hookRead("read"); hookRead("pread"); hookRead("pread64");
  hookReadv("readv"); hookFgets("fgets"); hookSyscall();
  log("native property + build.prop + cmdline consistency bypass installed");
})();
