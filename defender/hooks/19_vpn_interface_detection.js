/*
 * 19_vpn_interface_detection.js
 * Frida hook for 19_vpn_interface_detection.cpp
 *
 * Targets:
 *   - /proc/net/dev, /proc/net/route, /proc/net/ipv6_route, /proc/net/if_inet6
 *     interface names sanitized so tun/tap/ppp/wg/ipsec/... become eth0xxx.
 *   - Java NetworkInfo.isVpn / NetworkCapabilities.hasTransport(TRANSPORT_VPN).
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-19]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var VPN_PREFIXES = ["tun", "tap", "ppp", "wg", "ipsec", "pptp", "l2tp", "vpn", "utun", "tailscale"];

  function isVpnIface(name) {
    var low = name.toLowerCase();
    for (var i = 0; i < VPN_PREFIXES.length; i++) {
      if (low.indexOf(VPN_PREFIXES[i]) === 0) return true;
    }
    return false;
  }

  function benignIface(name) {
    var len = name.length;
    var base = "eth0";
    var out = "";
    while (out.length < len) out += base;
    return out.substring(0, len);
  }

  function sanitizeIfaceToken(tok) {
    // Preserve trailing punctuation like ':' if present.
    var suffix = "";
    var core = tok;
    if (core.length > 1 && core.charAt(core.length - 1) === ":") {
      suffix = ":";
      core = core.substring(0, core.length - 1);
    }
    if (!core) return tok;
    if (!isVpnIface(core)) return tok;
    return benignIface(core) + suffix;
  }

  function sanitize(s, path) {
    if (path === "/proc/net/dev") {
      return s.replace(/^([ \t]*)([^\s:]+)(:)/gm, function (m, lead, iface, colon) {
        return isVpnIface(iface) ? lead + benignIface(iface) + colon : m;
      });
    }
    // Route tables / if_inet6: interface name is the last whitespace field.
    return s.replace(/(\S+)([ \t]*)(\r?\n|$)/g, function (m, last, sp, nl) {
      if (!isVpnIface(last)) return m;
      return benignIface(last) + sp + nl;
    });
  }

  function scrubBuffer(buf, len, path) {
    if (!buf || len <= 0) return;
    try {
      var raw = buf.readByteArray(len);
      if (!raw) return;
      var arr = new Uint8Array(raw);
      var s = "";
      for (var i = 0; i < len; i++) s += String.fromCharCode(arr[i]);
      var out = sanitize(s, path);
      if (out === s) return;
      for (var j = 0; j < len && j < out.length; j++) {
        var c = out.charCodeAt(j) & 0xff;
        if (c !== arr[j]) buf.add(j).writeU8(c);
      }
    } catch (e) {}
  }

  function isSensitive(path) {
    return path === "/proc/net/dev" || path === "/proc/net/route" ||
           path === "/proc/net/ipv6_route" || path === "/proc/net/if_inet6";
  }

  var fdMeta = {}, fileMeta = {};

  function hookOpen(name, pathIndex) {
    var p = findExport(name); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = null;
        try { var path = args[pathIndex].readUtf8String(); if (isSensitive(path)) this.meta = { path: path }; } catch (e) {}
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
        try { var path = args[0].readUtf8String(); if (isSensitive(path)) this.meta = { path: path }; } catch (e) {}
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
        try { var n = retval.toInt32(); if (n > 0) scrubBuffer(this.buf, Math.min(this.count, n), this.meta.path); } catch (e) {}
      }
    });
  }
  function hookFgets(name) {
    var p = findExport(name); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) { this.buf = args[0]; this.meta = fileMeta[args[2].toString()] || null; },
      onLeave: function (retval) {
        if (retval.isNull() || !this.meta) return;
        try { var s = this.buf.readCString(); if (s) scrubBuffer(this.buf, s.length, this.meta.path); } catch (e) {}
      }
    });
  }

  var NR = ({
    arm64: { read: 63, openat: 56, close: 57, pread64: 17 },
    arm: { read: 3, open: 5, openat: 322, close: 6, pread64: 180 },
    x64: { read: 0, open: 2, openat: 257, close: 3, pread64: 17 },
    ia32: { read: 3, open: 5, openat: 295, close: 6, pread64: 180 }
  }[Process.arch] || {});

  function hookSyscall() {
    var p = findExport("syscall"); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.mode = null; this.meta = null; this.buf = null; this.count = 0;
        try {
          var nr = args[0].toInt32();
          if (nr === NR.openat) {
            var path = args[1].readUtf8String();
            if (isSensitive(path)) { this.mode = "open"; this.meta = { path: path }; }
          } else if (nr === NR.open) {
            var path2 = args[0].readUtf8String();
            if (isSensitive(path2)) { this.mode = "open"; this.meta = { path: path2 }; }
          } else if (nr === NR.read || nr === NR.pread64) {
            var m = fdMeta[args[0].toInt32()];
            if (m) { this.mode = "read"; this.meta = m; this.buf = args[1]; this.count = args[2].toInt32(); }
          } else if (nr === NR.close) delete fdMeta[args[0].toInt32()];
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (!this.meta) return;
        try {
          var n = retval.toInt32();
          if (this.mode === "open") { if (n >= 0) fdMeta[n] = this.meta; }
          else if (this.mode === "read" && n > 0) scrubBuffer(this.buf, Math.min(this.count, n), this.meta.path);
        } catch (e) {}
      }
    });
  }

  hookOpen("open", 0); hookOpen("open64", 0); hookOpen("openat", 1);
  hookFopen("fopen"); hookFopen("fopen64");
  hookRead("read"); hookRead("pread"); hookRead("pread64");
  hookFgets("fgets"); hookSyscall();
  log("native /proc/net VPN interface sanitizer installed");

  try {
    Java.perform(function () {
      try {
        var NetworkInfo = Java.use("android.net.NetworkInfo");
        if (NetworkInfo.isVpn) {
          NetworkInfo.isVpn.overloads.forEach(function (ov) {
            try { ov.implementation = function () { return false; }; } catch (e) {}
          });
        }
      } catch (e) {}
      try {
        var NC = Java.use("android.net.NetworkCapabilities");
        if (NC.hasTransport) {
          NC.hasTransport.overloads.forEach(function (ov) {
            try {
              ov.implementation = function (transport) {
                if (Number(transport) === 4) return false; // TRANSPORT_VPN
                return ov.apply(this, arguments);
              };
            } catch (e) {}
          });
        }
      } catch (e) {}
      try {
        var CM = Java.use("android.net.ConnectivityManager");
        if (CM.getNetworkInfo) {
          CM.getNetworkInfo.overloads.forEach(function (ov) {
            try {
              var orig = ov.implementation;
              ov.implementation = function () {
                var info = orig.apply(this, arguments);
                try { if (info && info.isVpn) return info; } catch (e) {}
                return info;
              };
            } catch (e) {}
          });
        }
      } catch (e) {}
      log("java VPN hooks installed");
    });
  } catch (e) { log("Java hooks skipped: " + e); }
})();
