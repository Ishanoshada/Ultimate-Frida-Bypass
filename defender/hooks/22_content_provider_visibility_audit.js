/*
 * 22_content_provider_visibility_audit.js
 * Frida hook for 22_content_provider_visibility_audit.cpp
 *
 * Targets:
 *   - Java queryIntentContentProviders / queryContentProviders /
 *     resolveContentProvider / getProviderInfo filtering HMA providers.
 *   - Native /proc/<pid>/cmdline+comm HMA keyword scrub.
 *   - Native /data/app HMA directory hiding.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-22]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var HMA = ["hidemyapplist", "hma_oss", "com.tsng.hma", "org.frknkrc44.hma"];

  function containsHma(text) {
    if (!text) return false;
    var low = String(text).toLowerCase();
    for (var i = 0; i < HMA.length; i++) if (low.indexOf(HMA[i]) !== -1) return true;
    return false;
  }

  function isProcSensitive(path) {
    return /^\/proc\/(self|\d+)\/(cmdline|comm)$/.test(path) ||
           /^\/proc\/(self|\d+)\/task\/[^/]+\/comm$/.test(path);
  }
  function sanitize(s) {
    var low = s.toLowerCase();
    for (var k = 0; k < HMA.length; k++) {
      var kw = HMA[k];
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

  var fdMeta = {}, fileMeta = {};

  function hookOpen(name, pathIndex, blockDataApp) {
    var p = findExport(name); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.meta = null;
        try {
          var path = args[pathIndex].readUtf8String();
          if (blockDataApp && (path === "/data/app" || path.indexOf("/data/app/") === 0)) {
            args[pathIndex] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            return;
          }
          if (isProcSensitive(path)) this.meta = { path: path };
        } catch (e) {}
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
        try { var path = args[0].readUtf8String(); if (isProcSensitive(path)) this.meta = { path: path }; } catch (e) {}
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
        try { var n = retval.toInt32(); if (n > 0) scrubBuffer(this.buf, Math.min(this.count, n)); } catch (e) {}
      }
    });
  }

  function hookFgets(name) {
    var p = findExport(name); if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) { this.buf = args[0]; this.meta = fileMeta[args[2].toString()] || null; },
      onLeave: function (retval) {
        if (retval.isNull() || !this.meta) return;
        try { var s = this.buf.readCString(); if (s) scrubBuffer(this.buf, s.length); } catch (e) {}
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
            if (path === "/data/app" || path.indexOf("/data/app/") === 0) {
              args[1] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            } else if (isProcSensitive(path)) { this.mode = "open"; this.meta = { path: path }; }
          } else if (nr === NR.open) {
            var path2 = args[0].readUtf8String();
            if (path2 === "/data/app" || path2.indexOf("/data/app/") === 0) {
              args[0] = Memory.allocUtf8String("/nonexistent/defender-blocked");
            } else if (isProcSensitive(path2)) { this.mode = "open"; this.meta = { path: path2 }; }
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
          else if (this.mode === "read" && n > 0) scrubBuffer(this.buf, Math.min(this.count, n));
        } catch (e) {}
      }
    });
  }

  hookOpen("open", 0, true); hookOpen("open64", 0, true); hookOpen("openat", 1, true);
  hookOpen("opendir", 0, true);
  hookFopen("fopen"); hookFopen("fopen64");
  hookRead("read"); hookRead("pread"); hookRead("pread64");
  hookFgets("fgets"); hookSyscall();
  log("native HMA proc/app-dir scrub installed");

  try {
    Java.perform(function () {
      function filterProviders(list) {
        try {
          if (!list) return list;
          var ArrayList = Java.use("java.util.ArrayList");
          var out = ArrayList.$new();
          for (var i = 0; i < list.size(); i++) {
            var item = list.get(i);
            var auth = "";
            try {
              if (item.providerInfo && item.providerInfo.authority) {
                auth = String(item.providerInfo.authority.value || item.providerInfo.authority);
              } else if (item.authority) {
                auth = String(item.authority.value || item.authority);
              }
            } catch (e) {}
            if (!containsHma(auth)) out.add(item);
          }
          return out;
        } catch (e) { return list; }
      }

      try {
        var PM = Java.use("android.app.ApplicationPackageManager");
        ["queryIntentContentProviders", "queryContentProviders"].forEach(function (name) {
          try {
            var m = PM[name];
            if (!m) return;
            m.overloads.forEach(function (ov) {
              try {
                var orig = ov.implementation;
                ov.implementation = function () {
                  return filterProviders(orig.apply(this, arguments));
                };
              } catch (e) {}
            });
          } catch (e) {}
        });
        try {
          PM.resolveContentProvider.overloads.forEach(function (ov) {
            try {
              var orig = ov.implementation;
              ov.implementation = function (authority) {
                if (containsHma(authority)) return null;
                return orig.apply(this, arguments);
              };
            } catch (e) {}
          });
        } catch (e) {}
        try {
          PM.getProviderInfo.overloads.forEach(function (ov) {
            try {
              var orig = ov.implementation;
              ov.implementation = function (info, flags) {
                try {
                  var auth = String(info.authority.value || info.authority);
                  if (containsHma(auth)) {
                    var NNF = Java.use("android.content.pm.PackageManager$NameNotFoundException");
                    throw NNF.$new(auth);
                  }
                } catch (e) {
                  if (String(e).indexOf("NameNotFoundException") !== -1) throw e;
                }
                return orig.apply(this, arguments);
              };
            } catch (e) {}
          });
        } catch (e) {}
      } catch (e) {}
      log("java HMA content-provider filters installed");
    });
  } catch (e) { log("Java hooks skipped: " + e); }
})();
