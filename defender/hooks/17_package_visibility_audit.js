/*
 * 17_package_visibility_audit.js
 * Frida hook for 17_package_visibility_audit.cpp
 *
 * Targets:
 *   - /data/app directory scan (opendir/open/openat redirect).
 *   - ApplicationPackageManager getPackageInfo/getInstalledPackages/
 *     getInstalledApplications/getInstallerPackageName/queryIntent* hiding
 *     root/security packages and spoofing store installer.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-17]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var SUSPICIOUS = [
    "magisk", "kernelsu", "apatch", "supersu", "superuser", "rootbeer",
    "rootcheck", "rootcloak", "kingroot", "framaroot", "xposed", "lsposed",
    "edxposed", "frida", "hidemyapplist", "hma_oss", "shamiko"
  ];

  function isSuspiciousPackage(name) {
    if (!name) return false;
    var low = String(name).toLowerCase();
    for (var i = 0; i < SUSPICIOUS.length; i++) {
      if (low.indexOf(SUSPICIOUS[i]) !== -1) return true;
    }
    return false;
  }

  function hideDataAppPath(path) {
    if (!path) return false;
    return path === "/data/app" || path.indexOf("/data/app/") === 0;
  }

  // Native path hiding: defender scans /data/app via opendir/open.
  function hookOpen(name, pathIndex) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        try {
          var path = args[pathIndex].readUtf8String();
          if (hideDataAppPath(path)) {
            args[pathIndex] = Memory.allocUtf8String("/nonexistent/defender-blocked");
          }
        } catch (e) {}
      }
    });
  }
  function hookDir(name, pathIndex) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        try {
          var path = args[pathIndex].readUtf8String();
          if (hideDataAppPath(path)) {
            args[pathIndex] = Memory.allocUtf8String("/nonexistent/defender-blocked");
          }
        } catch (e) {}
      }
    });
  }

  var NR = ({
    arm64: { openat: 56 },
    arm: { open: 5, openat: 322 },
    x64: { open: 2, openat: 257 },
    ia32: { open: 5, openat: 295 }
  }[Process.arch] || {});

  function hookSyscall() {
    var p = findExport("syscall");
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        try {
          var nr = args[0].toInt32();
          if (nr === NR.openat) {
            var path = args[1].readUtf8String();
            if (hideDataAppPath(path)) args[1] = Memory.allocUtf8String("/nonexistent/defender-blocked");
          } else if (nr === NR.open) {
            var path2 = args[0].readUtf8String();
            if (hideDataAppPath(path2)) args[0] = Memory.allocUtf8String("/nonexistent/defender-blocked");
          }
        } catch (e) {}
      }
    });
  }

  hookOpen("open", 0); hookOpen("open64", 0); hookOpen("openat", 1);
  hookDir("opendir", 0); hookDir("fdopendir", 0);
  hookSyscall();
  log("native /data/app visibility blocked");

  try {
    Java.perform(function () {
      function filterList(list) {
        try {
          if (!list) return list;
          var ArrayList = Java.use("java.util.ArrayList");
          var out = ArrayList.$new();
          for (var i = 0; i < list.size(); i++) {
            var item = list.get(i);
            var name = "";
            try {
              if (item.packageName) name = String(item.packageName.value || item.packageName);
              else if (item.packageName) name = String(item.packageName);
            } catch (e) {
              try { name = String(item); } catch (e2) {}
            }
            if (!isSuspiciousPackage(name)) out.add(item);
          }
          return out;
        } catch (e) { return list; }
      }

      function hookClass(cn, specs) {
        try {
          var cls = Java.use(cn);
          specs.forEach(function (spec) {
            try {
              var m = cls[spec.name];
              if (!m) return;
              m.overloads.forEach(function (ov) {
                try {
                  var orig = ov.implementation;
                  ov.implementation = spec.impl(orig);
                } catch (e) {}
              });
            } catch (e) {}
          });
        } catch (e) {}
      }

      var pmSpecs = [
        {
          name: "getPackageInfo",
          impl: function (orig) {
            return function (pkg, flags) {
              if (isSuspiciousPackage(pkg)) {
                var NNF = Java.use("android.content.pm.PackageManager$NameNotFoundException");
                throw NNF.$new(String(pkg));
              }
              return orig.apply(this, arguments);
            };
          }
        },
        {
          name: "getInstalledPackages",
          impl: function (orig) {
            return function () { return filterList(orig.apply(this, arguments)); };
          }
        },
        {
          name: "getInstalledApplications",
          impl: function (orig) {
            return function () { return filterList(orig.apply(this, arguments)); };
          }
        },
        {
          name: "getPackageInfoAsUser",
          impl: function (orig) {
            return function (pkg) {
              if (isSuspiciousPackage(pkg)) {
                var NNF = Java.use("android.content.pm.PackageManager$NameNotFoundException");
                throw NNF.$new(String(pkg));
              }
              return orig.apply(this, arguments);
            };
          }
        },
        {
          name: "getInstallerPackageName",
          impl: function (orig) {
            return function () { return "com.android.vending"; };
          }
        },
        {
          name: "getInstallSourceInfo",
          impl: function (orig) {
            return function () { return orig.apply(this, arguments); };
          }
        }
      ];
      hookClass("android.app.ApplicationPackageManager", pmSpecs);
      hookClass("android.content.pm.PackageManager", []);
      log("java PackageManager hiding hooks installed");
    });
  } catch (e) { log("Java hooks skipped: " + e); }
})();
