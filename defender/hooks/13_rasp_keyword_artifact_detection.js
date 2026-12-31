/*
 * 13_rasp_keyword_artifact_detection.js
 * Frida hook for 13_rasp_keyword_artifact_detection.cpp
 *
 * Defender check:
 *   - Scans /proc/self/{maps,comm,cmdline,environ,mountinfo,status} and
 *     /proc/self/task/<tid>/comm, plus Android properties, for RASP/Frida/root/
 *     hooking/emulator/debug/insecure keywords; groups hits by category.
 *
 * Hook strategy:
 *   - Track opens of the scanned /proc files via libc and syscall() and scrub
 *     every signature keyword in read buffers (same length, replace with 'x').
 *     This also hides the always-present "TracerPid:" key in /proc/self/status.
 *   - Hook __system_property_get to return empty values for the audited keys,
 *     so the scanner skips adding "key=value" lines for them (the scanner
 *     matches property key names too, e.g. ro.secure=1 would still hit).
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-13]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var PROPS = [
    "ro.kernel.qemu", "ro.hardware", "ro.build.tags", "ro.product.model",
    "ro.build.fingerprint", "ro.debuggable", "ro.secure",
    "ro.boot.verifiedbootstate", "ro.boot.flash.locked", "service.adb.root"
  ];

  var SIGNATURES = [
    "frida", "gum-js-loop", "gum-js", "linjector", "re.frida.server",
    "frida-server", "frida-agent", "frida-gadget", "pool-frida",
    "gmain", "gdbus", "memfd:frida",
    "magisk", "kernelsu", "apatch", "supersu", "superuser", "busybox",
    "/system/bin/su", "/system/xbin/su", "/sbin/su", "/data/adb",
    "xposed", "lsposed", "edxposed", "riru", "zygisk", "substrate", "shamiko",
    "qemu_pipe", "goldfish_pipe", "qemu_trace", "goldfish", "ranchu",
    "sdk_gphone", "generic_x86", "android-x86", "ro.kernel.qemu",
    "tracerpid", "jdwp", "isdebuggerconnected", "waitingfordebugger",
    "development_settings_enabled", "adb_enabled", "ro.debuggable",
    "ro.secure", "test-keys", "verifiedbootstate", "flash.locked"
  ];

  function isSensitive(path) {
    if (!path) return false;
    if (/^\/proc\/(self|\d+|thread-self)\/(maps|comm|cmdline|environ|mountinfo|status)$/.test(path)) return true;
    if (/^\/proc\/(self|\d+|thread-self)\/task\/[^/]+\/comm$/.test(path)) return true;
    return false;
  }

  function sanitize(s) {
    var low = s.toLowerCase();
    for (var k = 0; k < SIGNATURES.length; k++) {
      var kw = SIGNATURES[k];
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

  // Property hook: return empty for audited keys so the scanner skips them.
  function hookProps() {
    var p = findExport("__system_property_get");
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.block = false;
        try {
          var key = args[0].readUtf8String();
          if (key && PROPS.indexOf(key) !== -1) {
            this.block = true;
            this.buf = args[1];
          }
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (!this.block) return;
        try {
          if (!this.buf.isNull()) this.buf.writeU8(0);
          retval.replace(ptr(0));
        } catch (e) {}
      }
    });
  }

  var fdMeta = {};
  var fileMeta = {};

  function hookOpen(name, pathIndex) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = null;
        try {
          var path = args[pathIndex].readUtf8String();
          if (path && isSensitive(path)) this.meta = { path: path };
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try {
          var fd = retval.toInt32();
          if (fd >= 0) fdMeta[fd] = this.meta;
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
        try {
          var path = args[0].readUtf8String();
          if (path && isSensitive(path)) this.meta = { path: path };
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (!this.meta || retval.isNull()) return;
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
    arm64: { read: 63, openat: 56, close: 57, pread64: 17, readv: 65 },
    arm: { read: 3, open: 5, openat: 322, close: 6, pread64: 180, readv: 145 },
    x64: { read: 0, open: 2, openat: 257, close: 3, pread64: 17, readv: 19 },
    ia32: { read: 3, open: 5, openat: 295, close: 6, pread64: 180, readv: 145 }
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
        try {
          var nr = args[0].toInt32();
          if (nr === NR.openat) {
            var path = args[1].readUtf8String();
            if (path && isSensitive(path)) { this.mode = "open"; this.meta = { path: path }; }
          } else if (nr === NR.open) {
            var path2 = args[0].readUtf8String();
            if (path2 && isSensitive(path2)) { this.mode = "open"; this.meta = { path: path2 }; }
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

  hookProps();
  hookOpen("open", 0);
  hookOpen("open64", 0);
  hookOpen("openat", 1);
  hookFopen("fopen");
  hookFopen("fopen64");
  hookRead("read");
  hookRead("pread");
  hookRead("pread64");
  hookReadv("readv");
  hookFgets("fgets");
  hookSyscall();
  log("RASP keyword scrubber + property hider installed");
})();
