/*
 * defender/hooks/05_file_and_root_detection.js
 * Frida hook for defender/05_file_and_root_detection.cpp
 *
 * Defender check:
 *   - Raw faccessat/access on root artifacts (/system/bin/su, /data/adb/magisk,
 *     /data/local/tmp/frida-server, ...).
 *   - Reads /proc/self/mountinfo looking for magisk/ksu/apatch/riru/zygisk/overlay.
 *   - Reads /sys/fs/selinux/enforce and flags "0" (permissive).
 *
 * Hook strategy:
 *   - Redirect blocked paths to a nonexistent path in open/openat/faccessat/
 *     faccessat2/newfstatat/stat/lstat/access and their syscall() variants.
 *   - Sanitize /proc/self/mountinfo read buffers (blank marker words).
 *   - Sanitize /sys/fs/selinux/enforce reads to "1" (enforcing).
 *   - Java File.exists/isFile/canRead/length/listFiles hooks as fallback.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-05]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var BLOCKED = [
    "/system/bin/su", "/system/xbin/su", "/sbin/su", "/vendor/bin/su",
    "/data/adb/magisk", "/sbin/magisk", "/system/bin/magisk",
    "/data/adb/ksu", "/data/adb/ap", "/data/adb",
    "/system/bin/busybox", "/system/xbin/busybox",
    "/data/local/tmp/frida-server", "/data/local/tmp/frida",
    "/data/local/tmp/re.frida.server", "/data/local/tmp/linjector",
    "/data/local/tmp/hook.so", "/data/local/tmp/agent.so",
    "/su", "/system/app/Superuser.apk", "/system/xbin/daemonsu",
    "/su/bin/su", "/odm/bin/su", "/data/adb/modules"
  ];
  var MOUNT_MARKERS = ["magisk", "kernelsu", "ksu", "apatch", "riru", "zygisk", "overlay", "shamiko"];

  function isBlocked(path) {
    if (!path) return false;
    for (var i = 0; i < BLOCKED.length; i++) {
      if (path === BLOCKED[i] || path.indexOf(BLOCKED[i] + "/") === 0) return true;
    }
    return false;
  }

  function isSensitive(path) {
    if (!path) return false;
    return path === "/proc/self/mountinfo" ||
           /^\/proc\/(self|\d+)\/mountinfo$/.test(path) ||
           path === "/sys/fs/selinux/enforce";
  }

  function sanitize(s) {
    // mountinfo: blank out marker words preserving length; selinux enforce:
    // return "1" enforcing.
    if (/^\s*[01]\s*$/.test(s)) return "1" + s.substring(1);
    var parts = s.split("\n");
    for (var li = 0; li < parts.length; li++) {
      var line = parts[li];
      var low = line.toLowerCase();
      for (var k = 0; k < MOUNT_MARKERS.length; k++) {
        var kw = MOUNT_MARKERS[k];
        var idx = low.indexOf(kw);
        while (idx !== -1) {
          var repl = "";
          for (var i = 0; i < kw.length; i++) repl += "x";
          line = line.substring(0, idx) + repl + line.substring(idx + kw.length);
          low = line.toLowerCase();
          idx = low.indexOf(kw, idx + kw.length);
        }
      }
      parts[li] = line;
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
      // For selinux "0\n" -> "1\n" same length.
      for (var j = 0; j < len && j < out.length; j++) {
        var c = out.charCodeAt(j) & 0xff;
        if (c !== arr[j]) buf.add(j).writeU8(c);
      }
    } catch (e) {}
  }

  var fdMeta = {};
  var fileMeta = {};
  var FAKE = null;

  function hookOpen(name, pathIndex) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = null;
        this.blocked = false;
        try {
          var path = args[pathIndex].readUtf8String();
          if (!path) return;
          if (isBlocked(path)) {
            args[pathIndex] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            this.blocked = true;
            return;
          }
          if (isSensitive(path)) this.meta = { path: path };
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (this.blocked || !this.meta) return;
        try {
          var fd = retval.toInt32();
          if (fd >= 0) fdMeta[fd] = this.meta;
        } catch (e) {}
      }
    });
  }

  function hookPathCheck(name, pathIndex) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        try {
          var path = args[pathIndex].readUtf8String();
          if (path && isBlocked(path)) {
            args[pathIndex] = Memory.allocUtf8String("/nonexistent/defender-blocked");
          }
        } catch (e) {}
      }
    });
  }

  function hookFopen(name) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = null;
        this.blocked = false;
        try {
          var path = args[0].readUtf8String();
          if (!path) return;
          if (isBlocked(path)) {
            args[0] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            this.blocked = true;
            return;
          }
          if (isSensitive(path)) this.meta = { path: path };
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (this.blocked || !this.meta || retval.isNull()) return;
        fileMeta[retval.toString()] = this.meta;
      }
    });
  }

  function hookRead(name) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = fdMeta[args[0].toInt32()] || null;
        this.buf = args[1];
        this.count = args[2].toInt32();
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try {
          var n = retval.toInt32();
          if (n > 0) scrubBuffer(this.buf, Math.min(this.count, n));
        } catch (e) {}
      }
    });
  }

  function hookReadv(name) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = fdMeta[args[0].toInt32()] || null;
        this.iov = args[1];
        this.iovcnt = args[2].toInt32();
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try {
          if (retval.toInt32() <= 0) return;
          var ps = Process.pointerSize;
          for (var i = 0; i < this.iovcnt; i++) {
            var base = this.iov.add(i * 2 * ps);
            var ptr = base.readPointer();
            var len = ps === 8 ? base.add(ps).readU64().toNumber() : base.add(ps).readU32();
            if (len > 0) scrubBuffer(ptr, len);
          }
        } catch (e) {}
      }
    });
  }

  function hookFgets(name) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.buf = args[0];
        this.meta = fileMeta[args[2].toString()] || null;
      },
      onLeave: function (retval) {
        if (retval.isNull() || !this.meta) return;
        try {
          var s = this.buf.readCString();
          if (s) scrubBuffer(this.buf, s.length);
        } catch (e) {}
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
    var p = findExport("syscall");
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.mode = null;
        this.meta = null;
        this.buf = null;
        this.count = 0;
        this.iov = null;
        this.iovcnt = 0;
        this.blocked = false;
        try {
          var nr = args[0].toInt32();
          if (nr === NR.openat) {
            var path = args[1].readUtf8String();
            if (path) {
              if (isBlocked(path)) { args[1] = Memory.allocUtf8String("/nonexistent/defender-blocked"); this.blocked = true; }
              else if (isSensitive(path)) { this.mode = "open"; this.meta = { path: path }; }
            }
          } else if (nr === NR.open) {
            var path2 = args[0].readUtf8String();
            if (path2) {
              if (isBlocked(path2)) { args[0] = Memory.allocUtf8String("/nonexistent/defender-blocked"); this.blocked = true; }
              else if (isSensitive(path2)) { this.mode = "open"; this.meta = { path: path2 }; }
            }
          } else if (nr === NR.faccessat || nr === NR.faccessat2 || nr === NR.newfstatat || nr === NR.fstatat64) {
            var pth = args[1].readUtf8String();
            if (pth && isBlocked(pth)) {
              args[1] = Memory.allocUtf8String("/nonexistent/defender-blocked");
              this.blocked = true;
            }
          } else if (nr === NR.read || nr === NR.pread64) {
            var m = fdMeta[args[0].toInt32()];
            if (m) { this.mode = "read"; this.meta = m; this.buf = args[1]; this.count = args[2].toInt32(); }
          } else if (nr === NR.readv) {
            var m2 = fdMeta[args[0].toInt32()];
            if (m2) { this.mode = "readv"; this.meta = m2; this.iov = args[1]; this.iovcnt = args[2].toInt32(); }
          } else if (nr === NR.close) {
            delete fdMeta[args[0].toInt32()];
          }
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try {
          var n = retval.toInt32();
          if (this.mode === "open") {
            if (n >= 0) fdMeta[n] = this.meta;
          } else if (this.mode === "read") {
            if (n > 0) scrubBuffer(this.buf, Math.min(this.count, n));
          } else if (this.mode === "readv" && n > 0) {
            var ps = Process.pointerSize;
            for (var i = 0; i < this.iovcnt; i++) {
              var base = this.iov.add(i * 2 * ps);
              var ptr = base.readPointer();
              var len = ps === 8 ? base.add(ps).readU64().toNumber() : base.add(ps).readU32();
              if (len > 0) scrubBuffer(ptr, len);
            }
          }
        } catch (e) {}
      }
    });
  }

  hookOpen("open", 0);
  hookOpen("open64", 0);
  hookOpen("openat", 1);
  hookOpen("__open_2", 0);
  hookOpen("__openat_2", 1);
  hookPathCheck("access", 0);
  hookPathCheck("faccessat", 1);
  if (findExport("faccessat2")) hookPathCheck("faccessat2", 1);
  hookPathCheck("stat", 0);
  hookPathCheck("lstat", 0);
  hookPathCheck("stat64", 0);
  hookPathCheck("lstat64", 0);
  hookPathCheck("__xstat", 1);
  hookPathCheck("__lxstat", 1);
  hookFopen("fopen");
  hookFopen("fopen64");
  hookRead("read");
  hookRead("pread");
  hookRead("pread64");
  hookReadv("readv");
  hookFgets("fgets");
  hookSyscall();
  log("native root path/mountinfo/selinux bypass installed");

  try {
    Java.perform(function () {
      var File = Java.use("java.io.File");
      var names = ["exists", "isFile", "isDirectory", "canRead", "canExecute", "length"];
      names.forEach(function (n) {
        try {
          var m = File[n];
          if (!m) return;
          var ols = m.overloads;
          for (var i = 0; i < ols.length; i++) {
            (function (ov) {
              try {
                ov.implementation = function () {
                  var path = "";
                  try { path = this.getAbsolutePath(); } catch (e) {}
                  if (isBlocked(path)) {
                    if (ov.returnType && ov.returnType.name === "boolean") return false;
                    return 0;
                  }
                  return ov.apply(this, arguments);
                };
              } catch (e) {}
            })(ols[i]);
          }
        } catch (e) {}
      });
      log("java.io.File hooks installed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
