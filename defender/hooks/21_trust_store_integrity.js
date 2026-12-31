/*
 * 21_trust_store_integrity.js
 * Frida hook for 21_trust_store_integrity.cpp
 *
 * Targets:
 *   - User CA directories (/data/misc/user/0/cacerts-added,
 *     /data/misc/keychain/cacerts-added) hidden from raw access/open/opendir.
 *   - /proc/self/maps sanitized to remove writable-path TLS/crypto libraries
 *     from the mapping snapshot.
 *   - Java File.exists() checks for user CA dirs.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-21]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var USER_CA = [
    "/data/misc/user/0/cacerts-added",
    "/data/misc/keychain/cacerts-added"
  ];

  function isBlockedPath(path) {
    if (!path) return false;
    for (var i = 0; i < USER_CA.length; i++) {
      if (path === USER_CA[i] || path.indexOf(USER_CA[i] + "/") === 0) return true;
    }
    return false;
  }
  function isMapsPath(path) {
    return /^\/proc\/(self|\d+|thread-self)\/maps$/.test(path);
  }
  function isSensitive(path) { return isMapsPath(path); }

  function isWritableLocation(low) {
    return low.indexOf("/data/local/tmp/") === 0 ||
           low.indexOf("/data/data/") === 0 ||
           low.indexOf("/data/user/") === 0 ||
           low.indexOf("/memfd:") === 0 ||
           low.indexOf("memfd:") === 0;
  }
  function blankLine(line) {
    var out = "";
    for (var i = 0; i < line.length; i++) out += (line.charAt(i) === "\r" ? "\r" : " ");
    return out;
  }
  function sanitize(s) {
    var parts = s.split("\n");
    for (var i = 0; i < parts.length; i++) {
      var line = parts[i];
      if (!line) continue;
      var m = /^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/i.exec(line);
      if (!m) continue;
      var path = m[7] || "";
      var low = path.toLowerCase();
      if (!isWritableLocation(low)) continue;
      if (low.indexOf("ssl") !== -1 || low.indexOf("crypto") !== -1 ||
          low.indexOf("conscrypt") !== -1 || low.indexOf("boringssl") !== -1 ||
          low.indexOf("mitm") !== -1) {
        parts[i] = blankLine(line);
      }
    }
    return parts.join("\n");
  }

  function scrubBuffer(buf, len) {
    if (!buf || len <= 0) return;
    try {
      var raw = buf.readByteArray(len);
      if (!raw) return;
      var arr = new Uint8Array(raw);
      var s = "";
      for (var i = 0; i < len; i++) s += String.fromCharCode(arr[i]);
      var out = sanitize(s);
      if (out === s) return;
      for (var j = 0; j < len && j < out.length; j++) {
        var c = out.charCodeAt(j) & 0xff;
        if (c !== arr[j]) buf.add(j).writeU8(c);
      }
    } catch (e) {}
  }

  var fdMeta = {}, fileMeta = {};

  function hookPathRedirect(name, pathIndex) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        try {
          var path = args[pathIndex].readUtf8String();
          if (isBlockedPath(path)) {
            args[pathIndex] = Memory.allocUtf8String("/nonexistent/defender-blocked");
          }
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
          if (isBlockedPath(path)) {
            args[pathIndex] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            return;
          }
          if (isSensitive(path)) this.meta = { path: path };
        } catch (e) {}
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
        try {
          var path = args[0].readUtf8String();
          if (isBlockedPath(path)) {
            args[0] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            return;
          }
          if (isSensitive(path)) this.meta = { path: path };
        } catch (e) {}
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
        try { var n = retval.toInt32(); if (n > 0) scrubBuffer(this.buf, Math.min(this.count, n)); } catch (e) {}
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
            if (len > 0) scrubBuffer(ptr2, len);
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
        try { var s = this.buf.readCString(); if (s) scrubBuffer(this.buf, s.length); } catch (e) {}
      }
    });
  }

  var NR = ({
    arm64: { read: 63, openat: 56, close: 57, pread64: 17, readv: 65, faccessat: 48, faccessat2: 439, newfstatat: 79 },
    arm: { read: 3, open: 5, openat: 322, close: 6, pread64: 180, readv: 145, faccessat: 334, faccessat2: 439, fstatat64: 327 },
    x64: { read: 0, open: 2, openat: 257, close: 3, pread64: 17, readv: 19, faccessat: 269, faccessat2: 439, newfstatat: 262 },
    ia32: { read: 3, open: 5, openat: 295, close: 6, pread64: 180, readv: 145, faccessat: 307, faccessat2: 439, fstatat64: 300 }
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
            if (isBlockedPath(path)) args[1] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            else if (isSensitive(path)) { this.mode = "open"; this.meta = { path: path }; }
          } else if (nr === NR.open) {
            var path2 = args[0].readUtf8String();
            if (isBlockedPath(path2)) args[0] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            else if (isSensitive(path2)) { this.mode = "open"; this.meta = { path: path2 }; }
          } else if (nr === NR.faccessat || nr === NR.faccessat2 || nr === NR.newfstatat || nr === NR.fstatat64) {
            var pth = args[1].readUtf8String();
            if (isBlockedPath(pth)) args[1] = Memory.allocUtf8String("/nonexistent/defender-blocked");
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
          else if (this.mode === "read" && n > 0) scrubBuffer(this.buf, Math.min(this.count, n));
          else if (this.mode === "readv" && n > 0) {
            var ps = Process.pointerSize;
            for (var i = 0; i < this.iovcnt; i++) {
              var base = this.iov.add(i * 2 * ps);
              var ptr2 = base.readPointer();
              var len = ps === 8 ? base.add(ps).readU64().toNumber() : base.add(ps).readU32();
              if (len > 0) scrubBuffer(ptr2, len);
            }
          }
        } catch (e) {}
      }
    });
  }

  hookPathRedirect("access", 0);
  hookPathRedirect("faccessat", 1);
  if (findExport("faccessat2")) hookPathRedirect("faccessat2", 1);
  hookPathRedirect("stat", 0);
  hookPathRedirect("lstat", 0);
  hookPathRedirect("stat64", 0);
  hookPathRedirect("lstat64", 0);
  hookPathRedirect("opendir", 0);
  hookOpen("open", 0); hookOpen("open64", 0); hookOpen("openat", 1);
  hookFopen("fopen"); hookFopen("fopen64");
  hookRead("read"); hookRead("pread"); hookRead("pread64");
  hookReadv("readv"); hookFgets("fgets"); hookSyscall();
  log("native user CA hiding + maps TLS-library scrub installed");

  try {
    Java.perform(function () {
      try {
        var File = Java.use("java.io.File");
        var exists = File.exists.overloads;
        for (var i = 0; i < exists.length; i++) {
          (function (ov) {
            try {
              var orig = ov.implementation;
              ov.implementation = function () {
                try {
                  var path = this.getAbsolutePath();
                  if (isBlockedPath(path)) return false;
                } catch (e) {}
                return orig.apply(this, arguments);
              };
            } catch (e) {}
          })(exists[i]);
        }
      } catch (e) {}
      log("java File.exists user CA hook installed");
    });
  } catch (e) { log("Java hooks skipped: " + e); }
})();
