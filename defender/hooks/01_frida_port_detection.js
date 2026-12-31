/*
 * defender/hooks/01_frida_port_detection.js
 * Frida hook for defender/01_frida_port_detection.cpp
 *
 * Defender check:
 *   - Parses /proc/net/tcp and /proc/net/tcp6 for listening ports 27042-27050.
 *   - Also cross-checks /proc/net/unix for Frida abstract socket names.
 *
 * Hook strategy:
 *   - Track raw opens of /proc/net/{tcp,tcp6,udp,udp6,unix} through libc and
 *     syscall(), then sanitize read buffers in place.
 *   - Rewrite port tokens 69A2..69AA (27042-27050) to 0000 and scrub known
 *     Frida socket keywords.
 *   - Redirect Java Socket/ServerSocket and native connect() probes away from
 *     the Frida default port range.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-01]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var FRIDA_PORTS = [27042, 27043, 27044, 27045, 27046, 27047, 27048, 27049, 27050];
  var KEYWORDS = ["frida", "gum-js-loop", "gum-js", "linjector", "gmain", "gdbus", "pool-frida"];

  function isNetPath(path) {
    return /^\/proc\/(self|\d+)\/net\/(tcp|tcp6|udp|udp6|unix)$/.test(path) ||
           /^\/proc\/net\/(tcp|tcp6|udp|udp6|unix)$/.test(path);
  }
  function isSensitive(path) { return isNetPath(path); }
  function isBlocked() { return false; }

  function scrubKeywords(s) {
    var low = s.toLowerCase();
    for (var k = 0; k < KEYWORDS.length; k++) {
      var kw = KEYWORDS[k];
      var idx = low.indexOf(kw);
      while (idx !== -1) {
        var out = "";
        for (var i = 0; i < kw.length; i++) out += "x";
        s = s.substring(0, idx) + out + s.substring(idx + kw.length);
        low = s.toLowerCase();
        idx = low.indexOf(kw, idx + kw.length);
      }
    }
    return s;
  }

  function sanitize(s) {
    // /proc/net/tcp* prints the port in uppercase hex after the address colon.
    // 27042..27050 == 0x69A2..0x69AA.
    s = s.replace(/:69A[2-9A](?![0-9A-Fa-f])/gi, function (m) {
      return m.charAt(0) + "0000";
    });
    return scrubKeywords(s);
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
        this.meta = null;
        this.buf = null;
        try {
          var fd = args[0].toInt32();
          var m = fdMeta[fd];
          if (m) {
            this.meta = m;
            this.buf = args[1];
            this.count = args[2].toInt32();
          }
        } catch (e) {}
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
            var fd = args[0].toInt32();
            var m = fdMeta[fd];
            if (m) {
              this.mode = "read";
              this.meta = m;
              this.buf = args[1];
              this.count = args[2].toInt32();
            }
          } else if (nr === NR.readv) {
            var fd2 = args[0].toInt32();
            if (fdMeta[fd2]) {
              this.mode = "readv";
              this.meta = fdMeta[fd2];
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

  function hookConnect() {
    var p = findExport("connect");
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        try {
          if (args[2].toInt32() < 4) return;
          var family = args[1].readU16();
          if (family !== 2 && family !== 10) return; // AF_INET / AF_INET6
          var portBytes = args[1].add(2);
          var b0 = portBytes.readU8();
          var b1 = portBytes.add(1).readU8();
          var port = (b0 << 8) | b1;
          if (FRIDA_PORTS.indexOf(port) !== -1) {
            portBytes.writeU8(0x30);       // 12345 = 0x3039 network order
            portBytes.add(1).writeU8(0x39);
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
  hookFgets("fgets_unlocked");
  hookSyscall();
  hookConnect();
  log("native /proc/net sanitizer + connect redirect installed");

  // Java-side port detection probes
  try {
    Java.perform(function () {
      function hookMethod(cls, method, overloads, impl) {
        try {
          var m = cls[method];
          if (!m) return;
          if (overloads) {
            for (var i = 0; i < overloads.length; i++) {
              try {
                m.overload.apply(m, overloads[i]).implementation = impl;
                return;
              } catch (e) {}
            }
          }
          if (m.overloads && m.overloads.length > 0) {
            for (var j = 0; j < m.overloads.length; j++) {
              try { m.overloads[j].implementation = impl; return; } catch (e) {}
            }
          } else {
            m.implementation = impl;
          }
        } catch (e) {}
      }
      var ServerSocket = Java.use("java.net.ServerSocket");
      var Socket = Java.use("java.net.Socket");
      hookMethod(ServerSocket, "$init", [["int"]], function (port) {
        return FRIDA_PORTS.indexOf(port) !== -1 ? this.$init(0) : this.$init(port);
      });
      hookMethod(ServerSocket, "$init", [["int", "int"]], function (port, backlog) {
        return FRIDA_PORTS.indexOf(port) !== -1 ? this.$init(0, backlog) : this.$init(port, backlog);
      });
      hookMethod(Socket, "$init", [["java.lang.String", "int"]], function (host, port) {
        return FRIDA_PORTS.indexOf(port) !== -1 ? this.$init(host, 12345) : this.$init(host, port);
      });
      hookMethod(Socket, "$init", [["java.net.InetAddress", "int"]], function (addr, port) {
        return FRIDA_PORTS.indexOf(port) !== -1 ? this.$init(addr, 12345) : this.$init(addr, port);
      });
      hookMethod(Socket, "connect", [["java.net.SocketAddress"]], function (endpoint) {
        try {
          var s = endpoint.toString();
          var m = /:(\d+)$/.exec(s);
          if (m && FRIDA_PORTS.indexOf(parseInt(m[1], 10)) !== -1) return;
        } catch (e) {}
        return this.connect(endpoint);
      });
      log("java.net probes redirected");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
