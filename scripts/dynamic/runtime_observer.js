/* Attach-only Frida runtime observer for Crypto, Biometric/Auth, WebView, and Root/Debug checks.
 * Strictly read-only observation: does not bypass controls or alter return values.
 */
Java.perform(function () {
  function emit(kind, detail) {
    try {
      send({ type: kind, detail: String(detail) });
    } catch (e) {}
  }

  try {
    var Cipher = Java.use("javax.crypto.Cipher");
    Cipher.getInstance.overload("java.lang.String").implementation = function (transformation) {
      emit("crypto.cipher_getInstance", transformation);
      return this.getInstance(transformation);
    };
  } catch (e) {}

  try {
    var BiometricPrompt = Java.use("androidx.biometric.BiometricPrompt");
    BiometricPrompt.authenticate.overload("androidx.biometric.BiometricPrompt$PromptInfo").implementation = function (info) {
      emit("auth.biometric_without_crypto", "BiometricPrompt.authenticate(PromptInfo)");
      return this.authenticate(info);
    };
  } catch (e) {}

  try {
    var WebView = Java.use("android.webkit.WebView");
    WebView.loadUrl.overload("java.lang.String").implementation = function (url) {
      emit("platform.webview_loadUrl", url ? String(url).split("?")[0] : "");
      return this.loadUrl(url);
    };
  } catch (e) {}

  try {
    var Debug = Java.use("android.os.Debug");
    Debug.isDebuggerConnected.implementation = function () {
      var res = this.isDebuggerConnected();
      emit("resilience.isDebuggerConnected", res);
      return res;
    };
  } catch (e) {}
});
