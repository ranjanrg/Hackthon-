# app.py
# Flask backend using a trained phishing URL classifier
# Serves web frontend and provides scanning/reporting endpoints

from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import os, re, joblib, json
from datetime import datetime, timezone
import tldextract

# -------------------------
#  Load trained ML model
# -------------------------
MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model")
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_model.pkl")

if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(f"Trained model not found at {MODEL_PATH}. Run train_model.py first!")

clf = joblib.load(MODEL_PATH)

# -------------------------
#  Feature extraction for URLs
# -------------------------
def extract_features(url):
    ext = tldextract.extract(url)
    domain = ext.domain
    subdomain = ext.subdomain

    features = [
        len(url),                   # total URL length
        url.count('-'),             # number of hyphens
        url.count('@'),             # presence of @
        len(domain),                # domain length
        len(subdomain),             # subdomain length
        url.count('?'),             # number of query parameters
        int(url.startswith('https'))# HTTPS or not (1 = yes, 0 = no)
    ]
    return features

# -------------------------
#  Blacklist
# -------------------------
BLACKLIST = ["phishing.com", "malware.org"]

def extract_domains(text):
    domains = []
    for m in re.findall(r'https?://([A-Za-z0-9.-]+)', text):
        domains.append(m.lower())
    return domains

# -------------------------
#  Flask App Setup
# -------------------------
app = Flask(__name__, static_folder="web", static_url_path="")
CORS(app)

# -------------------------
#  Report storage (JSON)
# -------------------------
DB_PATH = os.path.join(MODEL_DIR, "reports.json")

def load_reports():
    if not os.path.exists(DB_PATH):
        with open(DB_PATH, "w") as f:
            json.dump([], f)
    with open(DB_PATH, "r") as f:
        return json.load(f)

def save_report_item(item):
    reports = load_reports()
    reports.insert(0, item)  # newest first
    with open(DB_PATH, "w") as f:
        json.dump(reports[:500], f, indent=2)

# -------------------------
#  API: Scan URL / Text
# -------------------------
@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json() or {}
    text = data.get("text","").strip()
    if not text:
        return jsonify({"error":"empty text"}), 400

    # Quick domain blacklist check
    domains = extract_domains(text)
    for d in domains:
        if d in BLACKLIST:
            return jsonify({
                "verdict":"malicious",
                "score": 0.99,
                "reasons": [f"blacklisted domain: {d}"]
            })

    # ML prediction using trained model
    X = [extract_features(text)]
    prediction = clf.predict(X)[0]

    if prediction == "phishing":
        verdict = "malicious"
    else:
        verdict = "safe"

    reasons = []

    # Check HTTPS
    if not text.startswith("https"):
        reasons.append("Not using HTTPS")

    # Check suspicious characters
    if "@" in text:
        reasons.append("Contains '@' character")
    if "-" in text:
        reasons.append("Contains '-' in URL")
    if "?" in text:
        reasons.append("Contains query parameters")

    # If no reasons added, fallback to ML
    if not reasons and prediction == "phishing":
        reasons.append("Detected by ML model")

    return jsonify({"verdict":verdict,
                    "score": 1.0 if verdict=="malicious" else 0.0,
                    "reasons":reasons
                    })

# -------------------------
#  API: Report submission  ✅ UPDATED
# -------------------------
@app.route("/api/report", methods=["POST"])
def api_report():
    data = request.get_json() or {}
    text = data.get("text", "").strip()
    user_meta = data.get("meta", {})
    if not text:
        return jsonify({"error": "empty text"}), 400

    # ML prediction
    X = [extract_features(text)]
    prediction = clf.predict(X)[0]
    verdict = "malicious" if prediction == "phishing" else "safe"
    score = 1.0 if verdict == "malicious" else 0.0

    # Build human-readable reasons
    reasons = []
    if not text.startswith("https"):
        reasons.append("Not using HTTPS")
    if "@" in text:
        reasons.append("Contains '@' character")
    if "-" in text:
        reasons.append("Contains '-' in URL (often used for fake lookalikes)")
    if "?" in text:
        reasons.append("Contains query parameters (can hide tracking or phishing tokens)")
    if len(text) > 100:
        reasons.append("Unusually long URL (suspicious)")
    if text.count(".") > 3:
        reasons.append("Too many subdomains (possible obfuscation)")
    if not reasons and prediction == "phishing":
        reasons.append("Detected by ML model")

    # Save report
    item = {
        "id": datetime.utcnow().isoformat().replace(":", "-"),
        "text": text,
        "verdict": verdict,
        "score": score,
        "reasons": reasons,
        "meta": user_meta,
        "created": datetime.now(timezone.utc).isoformat()
    }
    save_report_item(item)
    return jsonify({"ok": True, "report": item})

# -------------------------
#  API: List reports
# -------------------------
@app.route("/api/reports", methods=["GET"])
def api_reports():
    reports = load_reports()
    return jsonify({"reports": reports[:200]})

# -------------------------
#  API: Add domain to blacklist
# -------------------------
@app.route("/api/blacklist", methods=["POST"])
def api_blacklist():
    data = request.get_json() or {}
    domain = (data.get("domain") or "").strip().lower()
    if not domain:
        return jsonify({"error":"missing domain"}), 400
    if domain not in BLACKLIST:
        BLACKLIST.append(domain)
    return jsonify({"ok":True, "blacklist": BLACKLIST})

# -------------------------
#  Serve frontend files
# -------------------------
@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_frontend(path):
    if path != "" and os.path.exists(os.path.join(app.static_folder, path)):
        return send_from_directory(app.static_folder, path)
    else:
        return send_from_directory(app.static_folder, "web.html")

# -------------------------
#  Run server
# -------------------------
if __name__ == "__main__":
    print("Starting SafeBrowse backend (http://localhost:8000)...")
    app.run(host="0.0.0.0", port=8000, debug=True)
