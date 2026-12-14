package org.repro.webviewprobe;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.TextView;

import org.json.JSONObject;

/**
 * One-shot probe activity.
 *
 * adb shell am start -n org.repro.webviewprobe/.MainActivity \
 *   -e mode A|N|C -e load url|data|base -e url <top> -e base <baseUrl> \
 *   -e probe img|script|css|audio|iframe|top -e sub <httpProbeUrl> -e cid <caseId>
 */
public class MainActivity extends Activity {
    static final String TAG = "WVPROBE";
    private WebView web;
    private TextView out;
    private String cid = "nocase";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        out = new TextView(this);
        out.setTextSize(11f);
        setContentView(out);

        String mode = getIntent().getStringExtra("mode");
        String load = getIntent().getStringExtra("load");
        String url = getIntent().getStringExtra("url");
        String base = getIntent().getStringExtra("base");
        String probe = getIntent().getStringExtra("probe");
        String sub = getIntent().getStringExtra("sub");
        String cidExtra = getIntent().getStringExtra("cid");
        if (mode == null) mode = "N";
        if (load == null) load = "url";
        if (probe == null) probe = "img";
        if (cidExtra != null) cid = cidExtra;

        web = new WebView(this);
        WebSettings s = web.getSettings();

        // `variant` controls whether the probe perturbs settings that are not
        // part of the variable under test.
        //
        //   clean     (default) -- only the MCP mode is set; every other setting
        //                          keeps its platform default. Use this for any
        //                          conclusion about mixed content.
        //   universal           -- additionally enables file access and universal
        //                          file access. Kept for the file:// takeover
        //                          demo, but it is a confounding variable for
        //                          mixed-content measurement.
        String variant = getIntent().getStringExtra("variant");
        if (variant == null) variant = "clean";
        boolean universal = "universal".equals(variant);

        s.setJavaScriptEnabled(true);
        if (universal) {
            s.setAllowFileAccess(true);
            s.setAllowFileAccessFromFileURLs(true);
            s.setAllowUniversalAccessFromFileURLs(true);
        }
        if ("A".equals(mode)) {
            s.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        } else if ("C".equals(mode)) {
            s.setMixedContentMode(WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE);
        } else {
            s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        }
        WebView.setWebContentsDebuggingEnabled(true);

        web.addJavascriptInterface(new ProbeBridge(cid), "Probe");
        final String fCid = cid;
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                emit("nav", r.getUrl().toString());
                return false;
            }

            @Override
            public void onPageFinished(WebView v, String u) {
                emit("finished", u);
            }
        });

        emit("start", "mode=" + mode + " load=" + load + " probe=" + probe);
        if ("data".equals(load)) {
            web.loadData(html(probe, sub), "text/html", "UTF-8");
        } else if ("base".equals(load)) {
            web.loadDataWithBaseURL(base, html(probe, sub), "text/html", "UTF-8", null);
        } else {
            web.loadUrl(url);
        }
    }

    private void emit(String ev, String detail) {
        try {
            JSONObject o = new JSONObject();
            o.put("cid", cid);
            o.put("ev", ev);
            o.put("detail", detail);
            Log.i(TAG, o.toString());
            out.append(ev + " " + detail + "\n");
        } catch (Exception ignored) {
        }
    }

    private String html(String probe, String sub) {
        String el;
        if ("script".equals(probe)) {
            el = "<script src=\"" + sub + "\"></script>";
        } else if ("css".equals(probe)) {
            el = "<link rel=stylesheet href=\"" + sub + "\" "
                    + "onload=\"Probe.log('css','loaded','" + cid + "')\" "
                    + "onerror=\"Probe.log('css','error','" + cid + "')\">";
        } else if ("audio".equals(probe)) {
            el = "<audio src=\"" + sub + "\" autoplay "
                    + "onloadeddata=\"Probe.log('audio','loaded','" + cid + "')\" "
                    + "onerror=\"Probe.log('audio','error','" + cid + "')\"></audio>";
        } else if ("iframe".equals(probe)) {
            el = "<iframe src=\"" + sub + "\" width=100 height=50></iframe>";
        } else if ("top".equals(probe)) {
            el = "<p>top</p>";
        } else {
            el = "<img src=\"" + sub + "\" "
                    + "onload=\"Probe.log('img','loaded','" + cid + "')\" "
                    + "onerror=\"Probe.log('img','error','" + cid + "')\">";
        }
        return "<!doctype html><meta charset=utf-8><body>" + el
                + "<script>try{Probe.log('page','loaded','" + cid + "')}catch(e){}</script>"
                + "</body>";
    }
}
