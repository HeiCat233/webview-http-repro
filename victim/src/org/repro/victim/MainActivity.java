package org.repro.victim;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.io.FileOutputStream;

/**
 * Vulnerable hybrid app: file:// origin + universal file access + JS bridge +
 * COMPATIBILITY_MODE + a remote script fetched over plain HTTP.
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
