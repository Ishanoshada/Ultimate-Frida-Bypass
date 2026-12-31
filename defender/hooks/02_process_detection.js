/*
 * defender/hooks/02_process_detection.js
 * Frida hook for defender/02_process_detection.cpp
 *
 * Defender check:
 *   - Enumerates /proc, reads /proc/<pid>/cmdline and /proc/<pid>/comm via raw
 *     syscalls, and matches Frida/linjector keywords.
 *
 * Hook strategy:
 *   - Track opens of /proc/<pid>/cmdline and /proc/<pid>/comm through libc and
 *     syscall(), then sanitize read buffers in place: keywords become harmless
 *     same-length text ("kworker" / spaces).
 *   - Hide /proc entries? Not needed once cmdline/comm are scrubbed, but
 *     opendir/readdir stays untouched to avoid breaking unrelated apps.
 *   - Java BufferedReader.readLine fallback filter (covers Java scanners).
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-02]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var KEYWORDS = [
    "frida-server", "frida_server", "re.frida.server", "frida-agent",
    "linjector", "gum-js-loop", "gmain", "gdbus", "frida"
  ];

  function isProcPath(path) {
    return /^\/proc\/(self|\d+)\/(cmdline|comm)$/.test(path) ||
           /^\/proc\/thread-self\/(cmdline|comm)$/.test(path);
  }
  function isSensitive(path) { return isProcPath(path); }
  function isBlocked() { return false; }

  function replaceWithNeutral(s, start, len) {
    // Keep the same byte length. Use spaces so cmdline trimming removes it and
    // comm becomes an empty-ish harmless name.
    var pad = "";
    for (var i = 0; i < len; i++) pad += " ";
    return s.substring(0, start) + pad + s.substring(start + len);
  }

  function sanitize(s) {
    var low = s.toLowerCase();
    for (var k = 0; k < KEYWORDS.length; k++) {
      var kw = KEYWORDS[k];
      var idx = low.indexOf(kw);
      while (idx !== -1) {
        s = replaceWithNeutral(s, idx, kw.length);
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
            if (fdMeta[args[0].toInt32()]) {
              this.mode = "readv";
              this.meta = fdMeta[args[0].toInt32()];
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
  log("native /proc/*/cmdline+comm sanitizer installed");

  try {
    Java.perform(function () {
      var filtered = [
        "27042", "27043", "27044", "27045", "27046", "27047", "27048", "27049", "27050",
        "frida-server", "frida_server", "re.frida.server", "frida-agent", "linjector",
        "gum-js-loop", "gum-js", "pool-frida", "gmain", "gdbus", "frida"
      ];
      var BufferedReader = Java.use("java.io.BufferedReader");
      BufferedReader.readLine.implementation = function () {
        var line = this.readLine();
        if (line) {
          var low = line.toLowerCase();
          for (var i = 0; i < filtered.length; i++) {
            if (low.indexOf(filtered[i]) !== -1) return this.readLine();
          }
        }
        return line;
      };
      log("java.io.BufferedReader filter installed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
