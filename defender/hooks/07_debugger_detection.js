/*
 * 07_debugger_detection.js
 * Frida hook for 07_debugger_detection.cpp
 *
 * Defender check:
 *   - Raw reads of /proc/self/status and /proc/self/task/<tid>/status,
 *     parsing TracerPid; any value > 0 is flagged.
 *
 * Hook strategy:
 *   - Track opens of /proc/self/status and /proc/self/task/<tid>/status (also
 *     /proc/<pid>/... variants), then rewrite "TracerPid:\t<digits>" to
 *     "TracerPid:\t0" in place (same byte length, padded with spaces).
 *   - Java Debug/VMDebug/Process debugger hooks + BufferedReader rewrite.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-07]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  function isStatusPath(path) {
    return /^\/proc\/(self|\d+|thread-self)\/status$/.test(path) ||
           /^\/proc\/(self|\d+|thread-self)\/task\/[^/]+\/status$/.test(path);
  }
  function isSensitive(path) { return isStatusPath(path); }

  function sanitize(s) {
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
  log("native /proc/*/status TracerPid sanitizer installed");

  try {
    Java.perform(function () {
      function hookAll(cls, method, ret) {
        try {
          var m = cls[method];
          if (!m) return;
          var ovs = m.overloads;
          for (var i = 0; i < ovs.length; i++) {
            (function (ov) {
              try { ov.implementation = function () { return ret; }; } catch (e) {}
            })(ovs[i]);
          }
        } catch (e) {}
      }
      var Debug = Java.use("android.os.Debug");
      hookAll(Debug, "isDebuggerConnected", false);
      hookAll(Debug, "waitingForDebugger", false);
      try { hookAll(Java.use("android.os.Process"), "isDebuggerConnected", false); } catch (e) {}
      try { hookAll(Java.use("dalvik.system.VMDebug"), "isDebuggerConnected", false); } catch (e) {}
      try { hookAll(Java.use("dalvik.system.VMDebug"), "isDebuggerConnected", false); } catch (e) {}

      var BufferedReader = Java.use("java.io.BufferedReader");
      BufferedReader.readLine.implementation = function () {
        var line = this.readLine();
        if (line && line.indexOf("TracerPid:") !== -1) return "TracerPid:\t0";
        return line;
      };
      log("java Debug/VMDebug/BufferedReader hooks installed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
