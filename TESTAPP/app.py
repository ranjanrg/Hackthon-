# app.py
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import os, re, joblib, json
from datetime import datetime
import tldextract
import requests

# -------------------------
# Load trained ML model
# -------------------------
MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model")
MODEL_PATH = os.path.join(MODEL_DIR, "phishing_model.pkl")

if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(f"Trained model not found at {MODEL_PATH}. Run train_model.py first!")

clf = joblib.load(MODEL_PATH)

# -------------------------
# Feature extraction
# -------------------------
def extract_features(url):
    ext = tldextract.extract(url)
    domain = ext.domain
    subdomain = ext.subdomain
    features = [
        len(url),
        url.count('-'),
        url.count('@'),
        len(domain),
        len(subdomain),
        url.count('?'),
        int(url.startswith('https'))
    ]
    return features

# -------------------------
# Blacklist
# -------------------------
BLACKLIST = ["phishing.com", "malware.org"]

def extract_domains(text):
    domains = []
    for m in re.findall(r'https?://([A-Za-z0-9.-]+)', text):
        domains.append(m.lower())
    return domains

# -------------------------
# Flask app setup
# -------------------------
app = Flask(__name__, static_folder="web", static_url_path="")
CORS(app)

# -------------------------
# Report storage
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
# Hugging Face API for AI reasoning (optional)
# -------------------------
HF_API_KEY = ""  # Replace with your Hugging Face API key

def get_ai_reason(text):
    headers = {"Authorization": f"Bearer {HF_API_KEY}"}
    payload = {"inputs": f"Explain why this URL or SMS may be phishing/fraud: {text}"}
    try:
        response = requests.post(
            "https://api-inference.huggingface.co/models/google/flan-t5-small",  # smaller & faster model
            headers=headers,
            json=payload,
            timeout=5
        )
        output = response.json()
        if isinstance(output, list) and "generated_text" in output[0]:
            return output[0]["generated_text"]
        elif isinstance(output, dict) and "error" in output:
            return "No reasoning generated (HF API error)."
        else:
            return str(output)
    except Exception as e:
        return f"No reasoning generated (Exception: {e})"

# -------------------------
# API: Scan URL / Text
# -------------------------
@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json() or {}
    text = data.get("text", "").strip()
    if not text:
        return jsonify({"error":"empty text"}), 400

    # Quick blacklist check
    domains = extract_domains(text)
    for d in domains:
        if d in BLACKLIST:
            return jsonify({
                "verdict": "malicious",
                "score": 1.0,
                "reasons": [f"Blacklisted domain: {d}"],
                "ai_reason": get_ai_reason(text)
            })

    # ML prediction
    X = [extract_features(text)]
    prediction = clf.predict(X)[0]
    verdict = "malicious" if prediction == "phishing" else "safe"
    score = 1.0 if verdict == "malicious" else 0.0

    # Local reasons
    reasons = []
    if verdict == "malicious":
        if not text.startswith("https"):
            reasons.append("Not using HTTPS")
        if "@" in text:
            reasons.append("Contains '@' character")
        if "-" in text:
            reasons.append("Contains '-' in URL")
        if "?" in text:
            reasons.append("Contains query parameters")
        if len(text) > 100:
            reasons.append("Unusually long URL")
        if text.count(".") > 3:
            reasons.append("Too many subdomains")
        if not reasons:
            reasons.append("Detected by ML model")
        ai_reason = get_ai_reason(text)  # call AI reasoning only for suspicious
    else:
        reasons.append("No suspicious patterns detected")
        ai_reason = None

    return jsonify({
        "verdict": verdict,
        "score": score,
        "reasons": reasons,
        "ai_reason": ai_reason
    })

# -------------------------
# API: Report submission
# -------------------------
@app.route("/api/report", methods=["POST"])
def api_report():
    data = request.get_json() or {}
    text = data.get("text", "").strip()
    user_meta = data.get("meta", {})
    if not text:
        return jsonify({"error":"empty text"}), 400

    # Scan
    X = [extract_features(text)]
    prediction = clf.predict(X)[0]
    verdict = "malicious" if prediction=="phishing" else "safe"
    score = 1.0 if verdict=="malicious" else 0.0

    # Local reasons
    reasons = []
    if verdict == "malicious":
        if not text.startswith("https"):
            reasons.append("Not using HTTPS")
        if "@" in text:
            reasons.append("Contains '@' character")
        if "-" in text:
            reasons.append("Contains '-' in URL")
        if "?" in text:
            reasons.append("Contains query parameters")
        if len(text) > 100:
            reasons.append("Unusually long URL")
        if text.count(".") > 3:
            reasons.append("Too many subdomains")
        if not reasons:
            reasons.append("Detected by ML model")
        ai_reason = get_ai_reason(text)
    else:
        reasons.append("No suspicious patterns detected")
        ai_reason = None

    # Save report
    item = {
        "id": datetime.utcnow().isoformat().replace(":", "-"),
        "text": text,
        "verdict": verdict,
        "score": score,
        "reasons": reasons,
        "ai_reason": ai_reason,
        "meta": user_meta,
        "created": datetime.utcnow().isoformat()
    }
    save_report_item(item)
    return jsonify({"ok": True, "report": item})

# -------------------------
# Other APIs: reports, blacklist, frontend
# -------------------------
@app.route("/api/reports", methods=["GET"])
def api_reports():
    reports = load_reports()
    return jsonify({"reports": reports[:200]})

@app.route("/api/blacklist", methods=["POST"])
def api_blacklist():
    data = request.get_json() or {}
    domain = (data.get("domain") or "").strip().lower()
    if not domain:
        return jsonify({"error":"missing domain"}), 400
    if domain not in BLACKLIST:
        BLACKLIST.append(domain)
    return jsonify({"ok":True, "blacklist": BLACKLIST})

@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_frontend(path):
    if path != "" and os.path.exists(os.path.join(app.static_folder, path)):
        return send_from_directory(app.static_folder, path)
    else:
        return send_from_directory(app.static_folder, "demoweb.html")

if __name__ == "__main__":
    print("Starting SafeBrowse backend (http://localhost:8000)...")
    app.run(host="0.0.0.0", port=8000, debug=True)

