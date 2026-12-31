/*
 * 08_hook_integrity_detection.js
 * Frida hook for 08_hook_integrity_detection.cpp
 *
 * Defender check:
 *   - dl_iterate_phdr: flags modules with suspicious names/locations and
 *     modules whose PT_LOAD segments contain both PF_X and PF_W.
 *   - /proc/self/maps: flags executable memfd mappings.
 *
 * Hook strategy:
 *   - Wrap dl_iterate_phdr callbacks: skip suspicious modules (return 0
 *     without invoking the app callback) and pass a copy of dl_phdr_info with
 *     PF_W cleared from PT_LOAD phdrs so the W+X heuristic never sees a write
 *     flag alongside an executable segment.
 *   - Sanitize /proc/self/maps read buffers: blank executable memfd lines and
 *     scrub suspicious module names.
 *   - Redirect dlopen/android_dlopen_ext away from suspicious module names.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-08]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var MODULE_KEYWORDS = [
    "frida", "gadget", "gum", "linjector", "xposed", "lsposed",
    "edxposed", "riru", "zygisk", "substrate", "magisk"
  ];
  var MAP_KEYWORDS = [
    "frida", "gadget", "gum-js", "gum", "linjector", "xposed", "lsposed",
    "edxposed", "riru", "zygisk", "substrate", "magisk", "memfd:"
  ];

  function isSuspiciousModule(path) {
    if (!path) return false;
    var low = path.toLowerCase();
    for (var i = 0; i < MODULE_KEYWORDS.length; i++) {
      if (low.indexOf(MODULE_KEYWORDS[i]) !== -1) return true;
    }
    if (low.indexOf("/data/local/tmp/") === 0) return true;
    if (low.indexOf("/data/user/") === 0 || low.indexOf("/data/data/") === 0) return true;
    if (low.indexOf("memfd:") === 0 || low.indexOf("/memfd:") === 0) return true;
    return false;
  }

  function isMapsPath(path) {
    return /^\/proc\/(self|\d+|thread-self)\/maps$/.test(path);
  }
  function isSensitive(path) { return isMapsPath(path); }

  function blankLine(line) {
    var out = "";
    for (var i = 0; i < line.length; i++) out += (line.charAt(i) === "\r" ? "\r" : " ");
    return out;
  }

  function sanitizeMaps(s) {
    var parts = s.split("\n");
    for (var li = 0; li < parts.length; li++) {
      var line = parts[li];
      if (!line) continue;
      var m = /^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/i.exec(line);
      if (!m) continue;
      var perms = m[3];
      var path = m[7] || "";
      var low = path.toLowerCase();
      var executable = perms.length >= 3 && perms.charAt(2) === "x";
      var isMemfdExec = executable && (low.indexOf("memfd:") === 0 || low.indexOf("/memfd:") === 0);
      var suspiciousName = false;
      for (var k = 0; k < MAP_KEYWORDS.length; k++) {
        if (low.indexOf(MAP_KEYWORDS[k]) !== -1) { suspiciousName = true; break; }
      }
      if (isMemfdExec || suspiciousName) {
        parts[li] = blankLine(line);
      } else if (executable && perms.charAt(0) === "r" && perms.charAt(1) === "w") {
        // rwx -> r-x for maps-level W+X signal
        parts[li] = line.substring(0, line.indexOf(perms)) + "r-x" + line.substring(line.indexOf(perms) + 3);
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
      var out = sanitizeMaps(s);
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

  // Wrap dl_iterate_phdr callback.
  function hookDlIteratePhdr() {
    var p = findExport("dl_iterate_phdr");
    if (!p) return;
    var origCb = null;
    var P = Process.pointerSize;
    var wrapper = new NativeCallback(function (infoPtr, size, dataPtr) {
      try {
        if (origCb === null || infoPtr.isNull()) return 0;
        var namePtr = infoPtr.add(P).readPointer();
        var name = "";
        if (!namePtr.isNull()) {
          try { name = namePtr.readUtf8String() || ""; } catch (e) {}
        }
        if (isSuspiciousModule(name)) return 0;

        var structSize = Math.max(size.toInt32(), 4 * P);
        var copy = Memory.alloc(structSize);
        copy.writeByteArray(infoPtr.readByteArray(structSize));

        var phdrPtr = copy.add(2 * P).readPointer();
        var phnum = copy.add(3 * P).readU16();
        if (!phdrPtr.isNull() && phnum > 0) {
          var phSize = P === 8 ? 56 : 32;
          var flagsOff = P === 8 ? 4 : 24;
          var total = phnum * phSize;
          var newPhdr = Memory.alloc(total);
          newPhdr.writeByteArray(phdrPtr.readByteArray(total));
          for (var i = 0; i < phnum; i++) {
            var ph = newPhdr.add(i * phSize);
            if (ph.readU32() === 1) { // PT_LOAD
              var flags = ph.add(flagsOff).readU32();
              // Clear PF_W (2) so has_exec && has_write is never true.
              if (flags & 2) ph.add(flagsOff).writeU32(flags & ~2);
            }
          }
          copy.add(2 * P).writePointer(newPhdr);
        }
        var fn = new NativeFunction(origCb, "int", ["pointer", "size", "pointer"]);
        return fn(copy, structSize, dataPtr);
      } catch (e) {
        return 0;
      }
    }, "int", ["pointer", "size", "pointer"]);

    Interceptor.attach(p, {
      onEnter: function (args) {
        origCb = args[0];
        args[0] = wrapper;
      },
      onLeave: function () {
        origCb = null;
      }
    });
  }

  function hookDlopen(name) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        try {
          if (args[0].isNull()) return;
          var filename = args[0].readUtf8String();
          if (filename && isSuspiciousModule(filename)) {
            args[0] = Memory.allocUtf8String("/nonexistent/defender-blocked.so");
          }
        } catch (e) {}
      }
    });
  }

  hookDlIteratePhdr();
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
  hookDlopen("dlopen");
  hookDlopen("android_dlopen_ext");
  log("dl_iterate_phdr wrapper + /proc/self/maps sanitizer installed");
})();
