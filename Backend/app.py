# app.py
from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
import joblib
import re
from urllib.parse import urlparse
import os, sys

app = Flask(__name__, static_folder=None)
CORS(app, resources={r"/*": {"origins": "*"}})

def resource_path(rel_path: str) -> str:
    if hasattr(sys, '_MEIPASS'):
        base = sys._MEIPASS
    else:
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, rel_path)

# Load model (expects model.pkl containing (model, feature_names))
model, feature_names = joblib.load(resource_path('model.pkl'))

# Fast default enrichment (keeps API snappy)
def domain_age_days_cached(host): return 9999
def tls_cert_age_days_cached(host): return -1

def extract_features(url):
    parsed = urlparse(str(url))
    host = (parsed.netloc or "").lower().split(':')[0]
    path = (parsed.path or "").lower()
    query = (parsed.query or "").lower()
    full = str(url).lower()

    features = {}
    features['length'] = len(full)
    features['num_dots'] = host.count('.')
    features['has_at'] = 1 if '@' in full else 0
    features['has_ip'] = 1 if re.match(r'^\d+\.\d+\.\d+\.\d+$', host) else 0
    features['has_https'] = 1 if full.startswith('https') else 0
    features['count_digits'] = sum(c.isdigit() for c in full)
    features['count_hyphen'] = full.count('-')
    features['susp_tld'] = 1 if host.endswith(('.xyz','.ru','.top','.club','.info','.work','.click','.loan')) else 0
    features['long_path'] = 1 if len(path) > 20 else 0
    features['query_present'] = 1 if query else 0
    suspicious_tokens = ['login','verify','secure','update','account','webscr','confirm','bank','paypal','signin']
    features['susp_token'] = sum(1 for t in suspicious_tokens if t in full)

    features['domain_age_days'] = domain_age_days_cached(host)
    features['tls_cert_age_days'] = tls_cert_age_days_cached(host)

    # ensure ordering matches training
    row = [features[name] for name in feature_names]
    return row

@app.route('/check')
def check():
    url = request.args.get('url','')
    if not url:
        return jsonify({"error":"no url provided"}), 400
    try:
        X = [extract_features(url)]
        proba = float(model.predict_proba(X)[0][1])
        pred = int(model.predict(X)[0])
        label = 'phishing' if pred==1 else 'legit'
        if proba >= 0.8: verdict='phishing'
        elif proba >= 0.4: verdict='suspicious'
        else: verdict='safe'
        return jsonify({"url":url,"prob_phishing":proba,"label":label,"verdict":verdict})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ---------- Fancy homepage (single-file) ----------
HOME_HTML = r"""
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Phish Guard — Demo</title>
<style>
:root{--bg:#0b1220;--card:#07101a;--accent:#06b6d4;--ok:#2ecc71;--warn:#f39c12;--bad:#e74c3c;--muted:#98a4b3}
body{margin:0;background:linear-gradient(180deg,#07101a,#02060a);color:#e6eef6;font-family:Segoe UI,Roboto,Arial;display:flex;align-items:center;justify-content:center;height:100vh}
.container{width:820px;max-width:96%;background:linear-gradient(180deg,rgba(255,255,255,0.02),rgba(255,255,255,0.01));border-radius:12px;padding:20px;box-shadow:0 10px 40px rgba(0,0,0,0.6);border:1px solid rgba(255,255,255,0.03)}
.header{display:flex;align-items:center;gap:12px}
.logo{width:48px;height:48px;border-radius:10px;background:linear-gradient(135deg,#05a3ad,#51e3df);display:flex;align-items:center;justify-content:center;color:#012; font-weight:700}
.title{font-size:20px;font-weight:700}
.grid{display:grid;grid-template-columns:1fr 360px;gap:18px;margin-top:16px}
.left{display:flex;flex-direction:column;gap:12px}
.input{display:flex;gap:8px}
.input input{flex:1;padding:10px;border-radius:8px;border:1px solid rgba(255,255,255,0.04);background:rgba(255,255,255,0.02);color:#dff;outline:none}
.btn{padding:10px 14px;border-radius:8px;border:0;background:linear-gradient(180deg,#06b6d4,#039fb0);color:#042a2f;font-weight:700;cursor:pointer}
.info{font-size:13px;color:var(--muted)}
.card{background:rgba(255,255,255,0.02);padding:14px;border-radius:10px;border:1px solid rgba(255,255,255,0.02)}
.result-big{font-size:18px;font-weight:800;padding:10px;border-radius:8px;text-align:center;margin-bottom:10px}
.result-big.safe{background:rgba(46,125,50,0.08);color:var(--ok)}
.result-big.suspicious{background:rgba(245,145,30,0.06);color:var(--warn)}
.result-big.phishing{background:rgba(198,50,50,0.06);color:var(--bad)}
.prog{height:12px;background:rgba(255,255,255,0.03);border-radius:999px;overflow:hidden;border:1px solid rgba(255,255,255,0.02)}
.prog .fill{height:100%;width:0%;background:linear-gradient(90deg,#ff6b6b,#ffd54d);transition:width 600ms}
.small{font-size:13px;color:var(--muted);margin-top:8px}
.jsonbox{background:#021018;padding:10px;border-radius:8px;color:#9fdbe9;max-height:300px;overflow:auto;border:1px solid rgba(255,255,255,0.02);font-family:monospace;font-size:13px}
.right h4{margin:0 0 8px 0}
.kv{display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px dashed rgba(255,255,255,0.02)}
.kv:last-child{border-bottom:0}
.footer{margin-top:14px;text-align:center;color:var(--muted);font-size:13px}
@media(max-width:900px){.grid{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="container" role="main">
  <div class="header">
    <div class="logo">PG</div>
    <div>
      <div class="title">Phish Guard — Demo</div>
      <div class="info">Local ML detector · quick checks · safe by design</div>
    </div>
  </div>

  <div class="grid">
    <div class="left">
      <div class="card">
        <div style="display:flex;align-items:center;gap:8px" class="input">
          <input id="inputUrl" placeholder="https://example.com" />
          <button id="scanBtn" class="btn">Scan</button>
        </div>
        <div id="status" class="small" style="margin-top:10px">Enter a URL and click Scan</div>
      </div>

      <div class="card" id="outCard" style="display:none">
        <div id="verdictBig" class="result-big neutral">—</div>
        <div class="prog" aria-hidden="true"><div id="progFill" class="fill"></div></div>
        <div class="small" id="probText">Probability: 0%</div>
        <div style="height:10px"></div>
        <div class="small">Raw API response:</div>
        <pre id="raw" class="jsonbox">-</pre>
      </div>
    </div>

    <div class="right">
      <div class="card">
        <h4>Summary</h4>
        <div class="kv"><div>Model</div><div><b>RandomForest</b></div></div>
        <div class="kv"><div>Endpoint</div><div><code>/check?url=...</code></div></div>
        <div class="kv"><div>Local API</div><div><code>http://127.0.0.1:5000</code></div></div>
        <div class="kv"><div>Tips</div><div style="max-width:220px;color:var(--muted)">Use a real page tab; not chrome://. For bulk scans use CLI.</div></div>
      </div>
      <div style="height:12px"></div>
      <div class="card small">
        <b>Quick test</b>
        <div style="margin-top:8px">Try: <code>https://google.com</code></div>
      </div>
    </div>
  </div>

  <div class="footer">Phish Guard — local demo. Use responsibly.</div>
</div>

<script>
const API_BASE = '/check'; // same host
const input = document.getElementById('inputUrl');
const scanBtn = document.getElementById('scanBtn');
const status = document.getElementById('status');
const outCard = document.getElementById('outCard');
const verdictBig = document.getElementById('verdictBig');
const progFill = document.getElementById('progFill');
const probText = document.getElementById('probText');
const raw = document.getElementById('raw');

function showResult(verdict, prob, json){
  outCard.style.display = 'block';
  verdictBig.className = 'result-big ' + (verdict || 'neutral');
  if(verdict === 'safe') verdictBig.textContent = '✅ SAFE';
  else if(verdict === 'suspicious') verdictBig.textContent = '⚠️ SUSPICIOUS';
  else if(verdict === 'phishing') verdictBig.textContent = '🚫 PHISHING';
  else verdictBig.textContent = '—';

  const pct = Math.max(0, Math.min(100, Math.round((prob||0)*100)));
  progFill.style.width = pct + '%';
  probText.textContent = 'Probability: ' + pct + '%';
  raw.textContent = JSON.stringify(json, null, 2);
}

async function scanUrl(url){
  status.textContent = 'Scanning...';
  try{
    const res = await fetch(API_BASE + '?url=' + encodeURIComponent(url));
    if(!res.ok) throw new Error('HTTP ' + res.status);
    const j = await res.json();
    showResult(j.verdict, j.prob_phishing, j);
    status.textContent = 'Scan complete';
  }catch(e){
    status.textContent = 'Error: ' + String(e);
    raw.textContent = '-';
  }
}

scanBtn.addEventListener('click', ()=> {
  const u = input.value.trim();
  if(!u){ status.textContent='Enter a URL first'; return; }
  scanUrl(u);
});

// allow Enter key
input.addEventListener('keydown', (ev)=>{ if(ev.key==='Enter'){ scanBtn.click(); } });

// quick auto-fill from query param ?url=
(function(){
  const params = new URLSearchParams(location.search);
  const u = params.get('url');
  if(u){ input.value = u; scanUrl(u); }
})();
</script>
</body>
</html>
"""

@app.route('/')
def home():
    return render_template_string(HOME_HTML)

if __name__ == '__main__':
    app.run(host="127.0.0.1", port=5000, debug=True)
