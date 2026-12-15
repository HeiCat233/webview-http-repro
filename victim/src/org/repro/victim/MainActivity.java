package org.repro.victim;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.io.FileOutputStream;

/**
 * 故意留漏洞的混合应用：file:// 来源 + 通用文件访问 + JS 桥 +
 * COMPATIBILITY_MODE + 一个走明文 HTTP 拉取的远程脚本。
 */
public class MainActivity extends Activity {
    static final String TAG = "VICTIM";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        seedSecret();

        WebView web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setAllowFileAccess(true);
        s.setAllowFileAccessFromFileURLs(true);
        s.setAllowUniversalAccessFromFileURLs(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE);
        WebView.setWebContentsDebuggingEnabled(true);

        web.addJavascriptInterface(new Bridge(this), "AndroidBridge");
        web.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageFinished(WebView v, String u) {
                Log.i(TAG, "finished " + u + " origin=" + v.getUrl());
            }
        });
        setContentView(web);
        web.loadUrl("file:///android_asset/index.html");
    }

    private void seedSecret() {
        try (FileOutputStream out = openFileOutput("secret.txt", MODE_PRIVATE)) {
            out.write("card=4111-1111-1111-1111\nsession=DEMO-TOKEN-42\n".getBytes("UTF-8"));
        } catch (Exception ignored) {
        }
    }
}
