// Optional: observe WebView API calls of a third-party app without patching it.
// frida -U -f <package> -l dyn/frida_hooks.js --no-pause

Java.perform(function () {
    var Settings = Java.use("android.webkit.WebSettings");
    var WebView = Java.use("android.webkit.WebView");

    Settings.setMixedContentMode.implementation = function (mode) {
        console.log("[mcp] " + mode + " " + (new Error().stack.split("\n")[2] || ""));
        return this.setMixedContentMode(mode);
    };

    WebView.loadUrl.overload("java.lang.String").implementation = function (url) {
        console.log("[loadUrl] " + url);
        return this.loadUrl(url);
    };

    WebView.loadDataWithBaseURL.implementation = function (base, data, mime, enc, hist) {
        console.log("[base] " + base);
        return this.loadDataWithBaseURL(base, data, mime, enc, hist);
    };

    WebView.addJavascriptInterface.implementation = function (obj, name) {
        console.log("[bridge] " + name + " -> " + obj.getClass().getName());
        return this.addJavascriptInterface(obj, name);
    };
});
