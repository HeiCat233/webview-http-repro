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
 * 一次性的探针 Activity。
 *
 * 它做的事情很简单：从 intent 参数里读出配置，创建一个 WebView，设好
 * MCP 模式，然后加载指定的内容；加载结果通过日志（logcat）打出来。
 *
 * 参数全部通过 adb 命令传入，所以可以全自动跑，不用手点：
 * adb shell am start -n org.repro.webviewprobe/.MainActivity \
 *   -e mode A|N|C -e load url|data|base -e url <top> -e base <baseUrl> \
 *   -e probe img|script|css|audio|iframe|top -e sub <httpProbeUrl> -e cid <caseId>
 *   [-e variant clean|universal]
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

        // 从 intent 里取参数：加载方式、URL、base、探针类型、子资源地址、用例 id
        String mode = getIntent().getStringExtra("mode");
        String load = getIntent().getStringExtra("load");
        String url = getIntent().getStringExtra("url");
        String base = getIntent().getStringExtra("base");
        String probe = getIntent().getStringExtra("probe");
        String sub = getIntent().getStringExtra("sub");
        String cidExtra = getIntent().getStringExtra("cid");
        // 没传的参数用默认值：N 模式、loadUrl、图片探针
        if (mode == null) mode = "N";
        if (load == null) load = "url";
        if (probe == null) probe = "img";
        if (cidExtra != null) cid = cidExtra;

        web = new WebView(this);
        WebSettings s = web.getSettings();

        // `variant` 控制探针要不要开启那些"与实验变量无关"的设置。
        //
        //   clean     （默认）—— 只设 MCP 模式，其余设置保持平台默认。
        //                          任何关于混合内容的结论都要用这个。
        //   universal          —— 额外开启文件访问和通用文件访问。
        //                          留作 file:// 接管的演示用；但它是
        //                          混合内容测量里的混淆变量，不能用来下结论。
        String variant = getIntent().getStringExtra("variant");
        if (variant == null) variant = "clean";
        boolean universal = "universal".equals(variant);

        s.setJavaScriptEnabled(true);
        if (universal) {
            s.setAllowFileAccess(true);
            s.setAllowFileAccessFromFileURLs(true);
            s.setAllowUniversalAccessFromFileURLs(true);
        }
        // 设置 MCP 模式：A 全放行 / C 只放被动 / N 全拦
        if ("A".equals(mode)) {
            s.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        } else if ("C".equals(mode)) {
            s.setMixedContentMode(WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE);
        } else {
            s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        }
        WebView.setWebContentsDebuggingEnabled(true);

        // 暴露一个 JS 桥，网页里的脚本可以调 Probe.log(...) 把事件写进 logcat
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
        // 按加载方式分派：内联 HTML / 带 base 的内联 HTML / 正常 loadUrl
        if ("data".equals(load)) {
            web.loadData(html(probe, sub), "text/html", "UTF-8");
        } else if ("base".equals(load)) {
            web.loadDataWithBaseURL(base, html(probe, sub), "text/html", "UTF-8", null);
        } else {
            web.loadUrl(url);
        }
    }

    private void emit(String ev, String detail) {
        // 把事件同时写到 logcat（JSON 格式）和屏幕上，方便 adb 抓取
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
        // 根据探针类型拼一段内联 HTML：img / script / css / audio / iframe / top
        // 每个元素都挂了 onload/onerror 回调，加载成功或失败都会写进日志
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
        // 最后再挂一段脚本，标记页面本身加载完成
        return "<!doctype html><meta charset=utf-8><body>" + el
                + "<script>try{Probe.log('page','loaded','" + cid + "')}catch(e){}</script>"
                + "</body>";
    }
}
