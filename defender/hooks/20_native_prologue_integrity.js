/*
 * 20_native_prologue_integrity.js
 * Frida hook for 20_native_prologue_integrity.cpp
 *
 * Defender check resolves sensitive libc symbols with dlsym(RTLD_DEFAULT, name)
 * and inspects their first bytes for hook trampolines (ARM64 B/BR/LDR+BR,
 * ARM32 B/LDR pc, x86 jmp/int3).
 *
 * Hook strategy:
 *   - Intercept dlsym/dlvsym and, for the monitored symbol names, return an
 *     executable clean stub whose prologue is just "ret"/"bx lr" (no jump or
 *     breakpoint pattern) so the prologue scanner sees clean bytes.
 *   - The real libc symbols remain hooked by Frida as usual for the app.
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-20]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  var MONITORED = [
    "open", "open64", "openat", "read", "pread64", "fgets",
    "connect", "fopen", "__system_property_get", "syscall"
  ];

  function makeCleanStub() {
    try {
      var page = Memory.alloc(Process.pageSize);
      Memory.protect(page, Process.pageSize, "rwx");
      var arch = Process.arch;
      if (arch === "arm64") {
        // ret
        page.writeByteArray([0xC0, 0x03, 0x5F, 0xD6]);
      } else if (arch === "arm") {
        // bx lr (little-endian)
        page.writeByteArray([0x1E, 0xFF, 0x2F, 0xE1]);
      } else {
        // ret (x86/x64)
        page.writeByteArray([0xC3]);
      }
      return page;
    } catch (e) {
      return null;
    }
  }

  var stub = makeCleanStub();
  if (!stub) {
    log("failed to allocate clean stub");
    return;
  }

  function hookLookup(name) {
    var p = findExport(name);
    if (!p) return;
    var symbolIndex = 1; // dlsym(handle, symbol), dlvsym(handle, symbol, version)
    Interceptor.attach(p, {
      onEnter: function (args) {
        this.watch = false;
        try {
          if (args[symbolIndex].isNull()) return;
          var sym = args[symbolIndex].readUtf8String();
          if (sym && MONITORED.indexOf(sym) !== -1) this.watch = true;
        } catch (e) {}
      },
      onLeave: function (retval) {
        if (!this.watch) return;
        try {
          if (!retval.isNull()) {
            retval.replace(stub);
          }
        } catch (e) {}
      }
    });
  }

  hookLookup("dlsym");
  hookLookup("dlvsym");
  log("dlsym/dlvsym clean-stub redirect installed for " + MONITORED.length + " symbols");
})();
