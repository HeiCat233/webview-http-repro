package org.repro.webviewprobe;

import android.util.Log;
import android.webkit.JavascriptInterface;

import org.json.JSONObject;

/** Receives callbacks from the injected probe page. */
public class ProbeBridge {
    private final String cid;

    ProbeBridge(String cid) {
        this.cid = cid;
    }

    @JavascriptInterface
    public void log(String ev, String detail, String id) {
        try {
            JSONObject o = new JSONObject();
            o.put("cid", cid);
            o.put("ev", ev);
            o.put("detail", detail);
            o.put("id", id);
            Log.i(MainActivity.TAG, o.toString());
        } catch (Exception ignored) {
        }
    }
}
