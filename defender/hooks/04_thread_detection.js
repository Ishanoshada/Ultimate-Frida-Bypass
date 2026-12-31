/*
 * defender/hooks/04_thread_detection.js
 * Frida hook for defender/04_thread_detection.cpp
 *
 * Defender check:
 *   - Enumerates /proc/self/task/<tid>/comm and .../status, matching names
 *     gmain, gdbus, gum-js-loop, gum-js, pool-frida, linjector, frida.
 *
 * Hook strategy:
 *   - Sanitize read buffers of /proc/self/task/<tid>/comm and .../status so those
 *     thread names look like benign "kworker" / "Thread-N" values.
 *   - Hook prctl(PR_SET_NAME) to rename suspicious names at creation time too.
 *   - Java Thread constructor rename (fallback for Java-created threads).
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-04]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var NAMES = ["gmain", "gdbus", "gum-js-loop", "gum-js", "pool-frida", "linjector", "frida"];

  function isTaskPath(path) {
    return /^\/proc\/(self|\d+|thread-self)\/task\/[^/]+\/(comm|status)$/.test(path) ||
           /^\/proc\/(self|\d+)\/(comm|status)$/.test(path);
  }
  function isSensitive(path) { return isTaskPath(path); }
  function isBlocked() { return false; }

  function neutralName(len) {
    var candidates = ["kworker", "Thread-", "pool-1", "Binder:"];
    var base = candidates[len % candidates.length];
    var out = "";
    while (out.length < len) out += base;
    return out.substring(0, len);
  }

  function sanitizeLine(s) {
    var low = s.toLowerCase();
    for (var k = 0; k < NAMES.length; k++) {
      var kw = NAMES[k];
      var idx = low.indexOf(kw);
      while (idx !== -1) {
        s = s.substring(0, idx) + neutralName(kw.length) + s.substring(idx + kw.length);
        low = s.toLowerCase();
        idx = low.indexOf(kw, idx + kw.length);
      }
    }
    return s;
  }

  function sanitize(s) {
    // /proc task status contains "Name:\tgmain\n"; handle line by line.
    var parts = s.split("\n");
    for (var i = 0; i < parts.length; i++) {
      if (parts[i].length > 0) parts[i] = sanitizeLine(parts[i]);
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

  function hookPrctl() {
    var p = findExport("prctl");
    if (!p) return;
    // PR_SET_NAME == 15 on Linux/Android.
    Interceptor.attach(p, {
      onEnter: function (args) {
        try {
          if (args[0].toInt32() === 15 && !args[1].isNull()) {
            var name = args[1].readUtf8String() || "";
            var low = name.toLowerCase();
            for (var i = 0; i < NAMES.length; i++) {
              if (low.indexOf(NAMES[i]) !== -1) {
                var replacement = Memory.allocUtf8String("kworker");
                args[1] = replacement;
                break;
              }
            }
          }
        } catch (e) {}
      }
    });
  }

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
  hookPrctl();
  log("native thread comm/status sanitizer + prctl rename installed");

  try {
    Java.perform(function () {
      var Thread = Java.use("java.lang.Thread");
      var hidden = ["gmain", "gdbus", "gum-js", "pool-frida", "linjector", "frida", "gum"];
      var overloads = Thread.$init.overloads;
      for (var i = 0; i < overloads.length; i++) {
        var ov = overloads[i];
        (function (original) {
          try {
            if (original.argumentTypes.length >= 3 &&
                original.argumentTypes[original.argumentTypes.length - 2].className === "java.lang.String") {
              original.implementation = function () {
                var args = Array.prototype.slice.call(arguments);
                var idx = args.length - 2;
                if (typeof args[idx] === "string") {
                  var low = args[idx].toLowerCase();
                  for (var k = 0; k < hidden.length; k++) {
                    if (low.indexOf(hidden[k]) !== -1) {
                      args[idx] = "Thread-" + Math.floor(Math.random() * 10000);
                      break;
                    }
                  }
                }
                return original.apply(this, args);
              };
            }
          } catch (e) {}
        })(ov);
      }
      log("java.lang.Thread rename installed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
