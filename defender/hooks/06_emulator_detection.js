/*
 * 06_emulator_detection.js
 * Frida hook for 06_emulator_detection.cpp
 *
 * Defender check:
 *   - Raw device-node probes (/dev/qemu_pipe, /dev/goldfish_pipe, /sys/qemu_trace,
 *     qemu malloc debug libs).
 *   - Native __system_property_get for qemu/hardware/fingerprint/model.
 *   - Reads /proc/version and /proc/cpuinfo for qemu/goldfish/ranchu/hypervisor.
 *
 * Hook strategy:
 *   - Spoof native Android properties in __system_property_get.
 *   - Redirect emulator device paths to a nonexistent path.
 *   - Scrub qemu/goldfish/ranchu/hypervisor keywords from /proc/version and
 *     /proc/cpuinfo read buffers.
 *   - Java Build/SystemProperties/TelephonyManager spoofing fallback.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-06]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var SPOOF = {
    "ro.kernel.qemu": "0",
    "ro.hardware": "qcom",
    "ro.build.fingerprint": "samsung/beyond1lte/beyond1:10/QP1A.190711.020/G973FXXU3ASG8:user/release-keys",
    "ro.product.model": "SM-G973F",
    "ro.product.brand": "samsung",
    "ro.product.device": "beyond1",
    "ro.product.name": "beyond1lte",
    "ro.product.manufacturer": "samsung",
    "ro.build.tags": "release-keys",
    "ro.build.type": "user",
    "ro.debuggable": "0",
    "ro.secure": "1",
    "ro.boot.verifiedbootstate": "green",
    "ro.boot.flash.locked": "1",
    "ro.bootloader": "G973FXXU3ASG8",
    "ro.serialno": "R3CN8JTMV3K"
  };
  var EMU_PATHS = [
    "/dev/qemu_pipe", "/dev/goldfish_pipe", "/sys/qemu_trace",
    "/system/lib/libc_malloc_debug_qemu.so", "/system/lib64/libc_malloc_debug_qemu.so"
  ];
  var KEYWORDS = ["qemu", "goldfish", "ranchu", "hypervisor", "sdk_gphone", "generic_x86", "android-x86"];

  function isEmuPath(path) {
    if (!path) return false;
    for (var i = 0; i < EMU_PATHS.length; i++) if (path === EMU_PATHS[i]) return true;
    return false;
  }
  function isSensitive(path) {
    return path === "/proc/version" || path === "/proc/cpuinfo";
  }

  function sanitize(s) {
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

  // --- native property spoofing ---
  function hookPropGet() {
    var p = findExport("__system_property_get");
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.val = null;
        try {
          var key = args[0].readUtf8String();
          if (key && Object.prototype.hasOwnProperty.call(SPOOF, key)) {
            this.val = SPOOF[key];
            this.buf = args[1];
          }
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (this.val === null) return;
        try {
          if (!this.buf.isNull()) {
            this.buf.writeUtf8String(this.val);
            retval.replace(ptr(this.val.length));
          } else {
            retval.replace(ptr(0));
          }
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
          if (!path) return;
          if (isEmuPath(path)) {
            args[pathIndex] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            return;
          }
          if (isSensitive(path)) this.meta = { path: path };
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

  function hookPathCheck(name, pathIndex) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        try {
          var path = args[pathIndex].readUtf8String();
          if (path && isEmuPath(path)) {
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
        try {
          var path = args[0].readUtf8String();
          if (!path) return;
          if (isEmuPath(path)) {
            args[0] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            return;
          }
          if (isSensitive(path)) this.meta = { path: path };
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
        try {
          var nr = args[0].toInt32();
          if (nr === NR.openat) {
            var path = args[1].readUtf8String();
            if (path) {
              if (isEmuPath(path)) args[1] = Memory.allocUtf8String("/nonexistent/defender-blocked");
              else if (isSensitive(path)) { this.mode = "open"; this.meta = { path: path }; }
            }
          } else if (nr === NR.open) {
            var path2 = args[0].readUtf8String();
            if (path2) {
              if (isEmuPath(path2)) args[0] = Memory.allocUtf8String("/nonexistent/defender-blocked");
              else if (isSensitive(path2)) { this.mode = "open"; this.meta = { path: path2 }; }
            }
          } else if (nr === NR.faccessat || nr === NR.faccessat2 || nr === NR.newfstatat || nr === NR.fstatat64) {
            var pth = args[1].readUtf8String();
            if (pth && isEmuPath(pth)) args[1] = Memory.allocUtf8String("/nonexistent/defender-blocked");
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
              var ptr2 = base.readPointer();
              var len = ps === 8 ? base.add(ps).readU64().toNumber() : base.add(ps).readU32();
              if (len > 0) scrubBuffer(ptr2, len);
            }
          }
        } catch (e) {}
      }
    });
  }

  hookPropGet();
  hookOpen("open", 0);
  hookOpen("open64", 0);
  hookOpen("openat", 1);
  hookPathCheck("access", 0);
  hookPathCheck("faccessat", 1);
  hookPathCheck("stat", 0);
  hookPathCheck("lstat", 0);
  hookFopen("fopen");
  hookFopen("fopen64");
  hookRead("read");
  hookRead("pread");
  hookRead("pread64");
  hookReadv("readv");
  hookFgets("fgets");
  hookSyscall();
  log("native property spoof + device-node/proc sanitizer installed");

  try {
    Java.perform(function () {
      var Build = Java.use("android.os.Build");
      var fields = {
        BRAND: "samsung", DEVICE: "beyond1", MODEL: "SM-G973F",
        MANUFACTURER: "samsung", HARDWARE: "qcom", PRODUCT: "beyond1lte",
        FINGERPRINT: SPOOF["ro.build.fingerprint"],
        TAGS: "release-keys", TYPE: "user", BOOTLOADER: "G973FXXU3ASG8"
      };
      Object.keys(fields).forEach(function (k) {
        try { if (Build[k]) Build[k].value = fields[k]; } catch (e) {}
      });
      try {
        var SysProps = Java.use("android.os.SystemProperties");
        var getOvs = SysProps.get.overloads;
        for (var i = 0; i < getOvs.length; i++) {
          (function (ov) {
            if (ov.argumentTypes.length < 1 || ov.argumentTypes[0].className !== "java.lang.String") return;
            ov.implementation = function () {
              var key = arguments[0];
              if (key && Object.prototype.hasOwnProperty.call(SPOOF, key)) return SPOOF[key];
              return ov.apply(this, arguments);
            };
          })(getOvs[i]);
        }
      } catch (e) {}
      try {
        var TM = Java.use("android.telephony.TelephonyManager");
        var wins = {
          getNetworkOperatorName: "T-Mobile", getSimOperatorName: "T-Mobile",
          getLine1Number: "+1234567890", getDeviceId: "123456789012345",
          getSubscriberId: "123456789012345", getSimSerialNumber: "1234567890123456789"
        };
        Object.keys(wins).forEach(function (m) {
          try {
            var ovs = TM[m].overloads;
            for (var j = 0; j < ovs.length; j++) {
              (function (ov) {
                ov.implementation = function () { return wins[m]; };
              })(ovs[j]);
            }
          } catch (e) {}
        });
      } catch (e) {}
      log("java Build/SystemProperties/TelephonyManager spoof installed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
