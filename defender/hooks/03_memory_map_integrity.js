/*
 * defender/hooks/03_memory_map_integrity.js
 * Frida hook for defender/03_memory_map_integrity.cpp
 *
 * Defender check:
 *   - Reads /proc/self/maps via direct syscalls and flags:
 *       * paths containing frida/gum/linjector/memfd
 *       * W+X (rwx) mappings
 *       * anonymous executable mappings
 *
 * Hook strategy:
 *   - Intercept opens of /proc/self/maps (and /proc/<pid>/maps) via libc and
 *     syscall(), then sanitize read buffers in place:
 *       * scrub known instrumentation keywords in path names
 *       * turn rwx permissions into r-x
 *       * remove execute permission on anonymous/bracket executable mappings
 *         (so is_anonymous_exec_region and rwx_count stay clean)
 *       * rename suspicious paths to benign [anon:dalvik-jit-code-cache]
 *   - Keep line lengths identical so map addresses/offsets are not corrupted.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-03]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var KEYWORDS = [
    "frida", "gum-js-loop", "gum-js", "linjector", "re.frida",
    "frida-agent", "frida-gadget", "pool-frida", "gum", "memfd"
  ];

  function isMapsPath(path) {
    return /^\/proc\/(self|\d+|thread-self)\/maps$/.test(path);
  }
  function isSensitive(path) { return isMapsPath(path); }
  function isBlocked() { return false; }

  function scrubWords(s) {
    var low = s.toLowerCase();
    for (var k = 0; k < KEYWORDS.length; k++) {
      var kw = KEYWORDS[k];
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

  function sanitizeLine(line) {
    // Format: start-end perms offset dev inode pathname
    var m = /^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/i.exec(line);
    if (!m) return scrubWords(line);
    var start = m[1], end = m[2], perms = m[3], rest = m[4] + " " + m[5] + " " + m[6];
    var path = m[7] || "";

    path = scrubWords(path);

    var p = perms.split("");
    if (p.length >= 3) {
      if (p[0] === "r" && p[1] === "w" && p[2] === "x") {
        p[1] = "-"; // rwx -> r-x
      }
      var isAnon = (path === "" || path.charAt(0) === "[");
      var isArtJit = path.indexOf("[anon:dalvik") !== -1 ||
                     path.indexOf("[anon:art") !== -1 ||
                     path.indexOf("[anon:libc_malloc") !== -1 ||
                     path.indexOf("/apex/") !== -1 ||
                     path.indexOf("/system/") !== -1;
      if (p[2] === "x" && isAnon && !isArtJit) {
        // Mark anonymous/bracket executable regions as non-executable in the
        // returned buffer; add a benign ART JIT-looking name where possible.
        p[2] = "-";
        if (path === "" || path.charAt(0) === "[") {
          var fake = "[anon:dalvik-jit]";
          if (path.length >= fake.length) {
            path = fake + path.substring(fake.length);
          } else if (path === "") {
            // Cannot lengthen the line safely; non-exec perms are enough.
          }
        }
      }
    }
    var out = start + "-" + end + " " + p.join("") + " " + rest;
    if (m[7] !== undefined) out += " " + path;
    return out;
  }

  function sanitize(s) {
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
            if (path && isSensitive(path)) {
              this.mode = "open";
              this.meta = { path: path };
            }
          } else if (nr === NR.open) {
            var path2 = args[0].readUtf8String();
            if (path2 && isSensitive(path2)) {
              this.mode = "open";
              this.meta = { path: path2 };
            }
          } else if (nr === NR.read || nr === NR.pread64) {
            var m = fdMeta[args[0].toInt32()];
            if (m) {
              this.mode = "read";
              this.meta = m;
              this.buf = args[1];
              this.count = args[2].toInt32();
            }
          } else if (nr === NR.readv) {
            var m2 = fdMeta[args[0].toInt32()];
            if (m2) {
              this.mode = "readv";
              this.meta = m2;
              this.iov = args[1];
              this.iovcnt = args[2].toInt32();
            }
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
  hookFopen("fopen");
  hookFopen("fopen64");
  hookRead("read");
  hookRead("pread");
  hookRead("pread64");
  hookReadv("readv");
  hookFgets("fgets");
  hookSyscall();
  log("native /proc/self/maps sanitizer installed");
})();
