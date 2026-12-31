/*
 * 09_tls_pinning.js
 * Frida hook for 09_tls_pinning.cpp
 *
 * Defender check:
 *   - Native OpenSSL/BoringSSL SPKI SHA-256 pin verification helper; the demo
 *     self-test checks whether native pinning is compiled in.
 *
 * Hook strategy:
 *   - Java: permissive X509TrustManager via SSLContext.init, OkHttp
 *     CertificatePinner, WebView SSL errors, HostnameVerifier, Conscrypt
 *     TrustManagerImpl.
 *   - Native: neutralize BoringSSL/OpenSSL verification entry points
 *     (SSL_CTX_set_verify, SSL_CTX_set_custom_verify, SSL_get_verify_result,
 *     X509_verify_cert, X509_STORE_CTX_get_error).
 */
(function () {
  "use strict";
  var TAG = "[DEF-BYPASS-09]";
  function log(m) { console.log(TAG + " " + m); }

  function findExport(name) {
    try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
    try { if (Module.findExportByName) return Module.findExportByName(null, name); } catch (e) {}
    try { return Module.getExportByName(null, name); } catch (e) {}
    return null;
  }

  // ---- Native BoringSSL / OpenSSL hooks ----
  function hookSetVerify() {
    var p = findExport("SSL_CTX_set_verify");
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (args) {
        args[1] = ptr(0);    // SSL_VERIFY_NONE
        args[2] = ptr(0);    // no callback
      }
    });
  }
  function hookSetCustomVerify() {
    var p = findExport("SSL_CTX_set_custom_verify");
    if (!p) return;
    var okCb = new NativeCallback(function () { return 0; }, "int", ["pointer", "pointer"]);
    Interceptor.attach(p, {
      onEnter: function (args) {
        args[1] = ptr(0);    // ssl_verify_none
        args[2] = okCb;      // always ssl_verify_ok (0)
      }
    });
  }
  function hookRet0(name) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onLeave: function (retval) { retval.replace(ptr(0)); }
    });
  }
  function hookRet1(name) {
    var p = findExport(name);
    if (!p) return;
    Interceptor.attach(p, {
      onLeave: function (retval) { retval.replace(ptr(1)); }
    });
  }
  function hookCertVerifyCallback() {
    var p = findExport("SSL_CTX_set_cert_verify_callback");
    if (!p) return;
    var okCb = new NativeCallback(function () { return 1; }, "int", ["pointer", "pointer"]);
    Interceptor.attach(p, {
      onEnter: function (args) {
        args[1] = okCb;
        args[2] = ptr(0);
      }
    });
  }

  hookSetVerify();
  hookSetCustomVerify();
  hookCertVerifyCallback();
  hookRet0("SSL_get_verify_result");
  hookRet0("X509_STORE_CTX_get_error");
  hookRet1("X509_verify_cert");
  log("native OpenSSL/BoringSSL verify hooks installed");

  // ---- Java hooks ----
  try {
    Java.perform(function () {
      var X509TrustManager = Java.use("javax.net.ssl.X509TrustManager");
      var SSLContext = Java.use("javax.net.ssl.SSLContext");

      var TrustManager = Java.registerClass({
        name: "dev.defender.TrustManagerBypass",
        implements: [X509TrustManager],
        methods: {
          checkClientTrusted: function () {},
          checkServerTrusted: function () {},
          getAcceptedIssuers: function () { return []; }
        }
      });
      var trustManagers = [TrustManager.$new()];

      var initOvs = SSLContext.init.overloads;
      for (var i = 0; i < initOvs.length; i++) {
        (function (ov) {
          try {
            if (ov.argumentTypes.length === 3) {
              ov.implementation = function (km, tm, sr) {
                return ov.call(this, km, trustManagers, sr);
              };
            }
          } catch (e) {}
        })(initOvs[i]);
      }

      // OkHttp CertificatePinner
      try {
        var Pinner = Java.use("okhttp3.CertificatePinner");
        if (Pinner.check) {
          var pOvs = Pinner.check.overloads;
          for (var j = 0; j < pOvs.length; j++) {
            (function (ov) {
              try { ov.implementation = function () {}; } catch (e) {}
            })(pOvs[j]);
          }
        }
      } catch (e) {}
      try {
        var OkHost = Java.use("okhttp3.internal.tls.OkHostnameVerifier");
        if (OkHost.verify) {
          var hOvs = OkHost.verify.overloads;
          for (var k = 0; k < hOvs.length; k++) {
            (function (ov) {
              try { ov.implementation = function () { return true; }; } catch (e) {}
            })(hOvs[k]);
          }
        }
      } catch (e) {}

      // WebView SSL errors
      try {
        var WebViewClient = Java.use("android.webkit.WebViewClient");
        var wOvs = WebViewClient.onReceivedSslError.overloads;
        for (var w = 0; w < wOvs.length; w++) {
          (function (ov) {
            try {
              ov.implementation = function (view, handler, error) {
                try { handler.proceed(); } catch (e) {}
              };
            } catch (e) {}
          })(wOvs[w]);
        }
      } catch (e) {}

      // Conscrypt TrustManagerImpl
      try {
        var TMI = Java.use("com.android.org.conscrypt.TrustManagerImpl");
        var ArrayList = Java.use("java.util.ArrayList");
        try {
          TMI.checkTrustedRecursive.implementation = function () {
            return ArrayList.$new();
          };
        } catch (e) {}
        try {
          TMI.checkTrusted.implementation = function () {
            return ArrayList.$new();
          };
        } catch (e) {}
        try {
          TMI.verifyChain.implementation = function (untrustedChain) {
            return untrustedChain;
          };
        } catch (e) {}
      } catch (e) {}

      log("java SSL pinning hooks installed");
    });
  } catch (e) {
    log("Java hooks skipped: " + e);
  }
})();
