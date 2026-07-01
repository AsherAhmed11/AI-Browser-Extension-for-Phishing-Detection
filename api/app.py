"""
Flask REST API for Phishing URL Detection

Endpoints:
  POST /predict  — Predict whether a URL is phishing
  GET  /health   — Health check endpoint

The model is loaded once at startup and cached in memory.
"""

import os
import sys
import json
import re
import logging
from urllib.parse import urlparse

import numpy as np
import pandas as pd
import joblib
from flask import Flask, request, jsonify
from flask_cors import CORS

# ── Setup paths ───────────────────────────────────────────────────────────────
API_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(API_DIR)
sys.path.insert(0, PROJECT_ROOT)

MODEL_PATH = os.path.join(PROJECT_ROOT, "models", "phishing_model.pkl")
FEATURE_COLS_PATH = os.path.join(PROJECT_ROOT, "models", "feature_columns.json")

# ── Import feature extraction ────────────────────────────────────────────────
from src.feature_extraction import extract_features

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

# ── Flask App ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app)  # Enable CORS for browser extension access

# ── Rate Limiting (optional) ─────────────────────────────────────────────────
try:
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address

    limiter = Limiter(
        app=app,
        key_func=get_remote_address,
        default_limits=["200 per minute", "50 per second"],
    )
    logger.info("Rate limiting enabled (flask-limiter)")
except ImportError:
    limiter = None
    logger.warning("flask-limiter not installed. Rate limiting disabled.")

# ── Load Model at Startup ────────────────────────────────────────────────────
_model = None
_feature_columns = None


def load_model():
    """Load the trained model and feature columns at startup."""
    global _model, _feature_columns

    if not os.path.exists(MODEL_PATH):
        logger.error(f"Model file not found: {MODEL_PATH}")
        logger.error("Please run 'python src/train_model.py' first to train the model.")
        return False

    if not os.path.exists(FEATURE_COLS_PATH):
        logger.error(f"Feature columns file not found: {FEATURE_COLS_PATH}")
        return False

    try:
        _model = joblib.load(MODEL_PATH)
        logger.info(f"Model loaded: {type(_model).__name__}")

        with open(FEATURE_COLS_PATH, "r") as f:
            _feature_columns = json.load(f)
        logger.info(f"Feature columns loaded: {len(_feature_columns)} features")

        return True
    except Exception as e:
        logger.error(f"Failed to load model: {e}")
        return False


def is_valid_url(url):
    """Basic URL validation."""
    if not url or not isinstance(url, str):
        return False
    url = url.strip()
    if len(url) < 4:
        return False
    # Must contain at least a dot or be an IP
    if "." not in url and ":" not in url:
        return False
    # Basic pattern check
    url_pattern = re.compile(
        r"^(https?://)?"  # optional protocol
        r"("
        r"([a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}"  # domain
        r"|"
        r"(\d{1,3}\.){3}\d{1,3}"  # or IP
        r")"
        r"(:\d+)?"  # optional port
        r"(/.*)?$",  # optional path
        re.IGNORECASE,
    )
    return bool(url_pattern.match(url))


def get_risk_level(confidence):
    """Determine risk level from phishing confidence score."""
    if confidence < 0.4:
        return "low"
    elif confidence <= 0.7:
        return "medium"
    else:
        return "high"



def _map_to_uci_features(features):
    """
    Map our 14 extracted URL features to the 30 UCI dataset feature format.

    UCI dataset uses {-1, 0, 1} encoding where:
      1  = legitimate indicator
      0  = suspicious / neutral
      -1 = phishing indicator

    Our extracted features are mapped to matching UCI columns.
    Unmappable UCI features default to 0 (suspicious/neutral).
    """
    uci = {}

    # 1. having_ip_address: -1 if IP used, 1 if domain name
    uci["having_ip_address"] = -1 if features.get("has_ip_address", 0) else 1

    # 2. url_length: 1 if <54 (legit), 0 if 54-75, -1 if >75 (phishing)
    url_len = features.get("url_length", 0)
    if url_len < 54:
        uci["url_length"] = 1
    elif url_len <= 75:
        uci["url_length"] = 0
    else:
        uci["url_length"] = -1

    # 3. shortining_service: -1 if URL is shortened (heuristic: very short URL)
    uci["shortining_service"] = -1 if url_len < 20 and url_len > 0 else 1

    # 4. having_at_symbol: -1 if '@' present, 1 otherwise
    uci["having_at_symbol"] = -1 if features.get("has_at_symbol", 0) else 1

    # 5. double_slash_redirecting: -1 if '//' after protocol, 1 otherwise
    uci["double_slash_redirecting"] = -1 if features.get("has_double_slash", 0) else 1

    # 6. prefix_suffix: -1 if hyphen in domain, 1 otherwise
    uci["prefix_suffix"] = -1 if features.get("has_hyphen", 0) else 1

    # 7. having_sub_domain: 1 if <=1 dot, 0 if 2 dots, -1 if >=3 dots
    num_dots = features.get("num_dots", 0)
    if num_dots <= 1:
        uci["having_sub_domain"] = 1
    elif num_dots == 2:
        uci["having_sub_domain"] = 0
    else:
        uci["having_sub_domain"] = -1

    # 8. sslfinal_state: 1 if HTTPS with valid indication, -1 if HTTP
    uci["sslfinal_state"] = 1 if features.get("is_https", 0) else -1

    # 9. domain_registration_length: map from domain_age (-1 means unknown)
    domain_age = features.get("domain_age", -1)
    if domain_age == -1:
        uci["domain_registration_length"] = 0  # unknown -> suspicious
    elif domain_age >= 365:
        uci["domain_registration_length"] = 1  # old domain -> legit
    else:
        uci["domain_registration_length"] = -1  # new domain -> phishing

    # 10. favicon: default neutral (can't determine from URL alone)
    uci["favicon"] = 0

    # 11. port: default legitimate (standard ports assumed)
    uci["port"] = 1

    # 12. https_token: -1 if 'https' appears in domain part (misleading)
    url_lower = ""
    uci["https_token"] = 1 if features.get("is_https", 0) else -1

    # 13. request_url: default neutral
    uci["request_url"] = 0

    # 14. url_of_anchor: default neutral
    uci["url_of_anchor"] = 0

    # 15. links_in_tags: default neutral
    uci["links_in_tags"] = 0

    # 16. sfh: -1 if phishing keywords present (SFH = server form handler)
    uci["sfh"] = -1 if features.get("has_phishing_keyword", 0) else 1

    # 17. submitting_to_email: default neutral
    uci["submitting_to_email"] = 1

    # 18. abnormal_url: based on suspicious TLD + entropy
    entropy = features.get("url_entropy", 0)
    has_suspicious = features.get("has_suspicious_tld", 0)
    if has_suspicious or entropy > 4.5:
        uci["abnormal_url"] = -1
    else:
        uci["abnormal_url"] = 1

    # 19. redirect: based on special chars (more redirects = more suspicious)
    special_count = features.get("special_char_count", 0)
    if special_count >= 4:
        uci["redirect"] = -1
    elif special_count >= 2:
        uci["redirect"] = 0
    else:
        uci["redirect"] = 1

    # 20. on_mouseover: default neutral (can't detect from URL)
    uci["on_mouseover"] = 1

    # 21. rightclick: default neutral
    uci["rightclick"] = 1

    # 22. popupwindow: default neutral
    uci["popupwindow"] = 1

    # 23. iframe: default neutral
    uci["iframe"] = 1

    # 24. age_of_domain: same as domain_registration_length
    uci["age_of_domain"] = uci["domain_registration_length"]

    # 25. dnsrecord: default neutral (assume DNS exists)
    uci["dnsrecord"] = 1

    # 26. web_traffic: default neutral (can't determine from URL)
    uci["web_traffic"] = 0

    # 27. page_rank: default neutral
    uci["page_rank"] = 0

    # 28. google_index: default neutral (assume indexed)
    uci["google_index"] = 1

    # 29. links_pointing_to_page: default neutral
    uci["links_pointing_to_page"] = 0

    # 30. statistical_report: based on digit ratio + phishing keywords
    digit_ratio = features.get("digit_ratio", 0)
    if features.get("has_phishing_keyword", 0) and digit_ratio > 0.1:
        uci["statistical_report"] = -1
    elif features.get("has_phishing_keyword", 0) or digit_ratio > 0.15:
        uci["statistical_report"] = -1
    else:
        uci["statistical_report"] = 1

    return uci


# -- API Endpoints --


@app.route("/health", methods=["GET"])
def health_check():
    """Health check endpoint."""
    return jsonify({
        "status": "ok",
        "model_loaded": _model is not None,
        "model_type": type(_model).__name__ if _model else None,
    })


@app.route("/predict", methods=["POST"])
def predict():
    """
    Predict whether a URL is phishing.

    Request body:
        { "url": "https://example.com" }

    Response:
        {
            "url": "https://example.com",
            "is_phishing": false,
            "confidence": 0.92,
            "risk_level": "low",
            "features": { ... }  // optional: extracted features
        }
    """
    try:
        # Check if model is loaded
        if _model is None or _feature_columns is None:
            return jsonify({
                "error": "Model not loaded. Please train the model first.",
                "hint": "Run: python src/train_model.py"
            }), 503

        # Parse request body
        data = request.get_json(silent=True)
        if data is None:
            return jsonify({
                "error": "Invalid JSON in request body."
            }), 400

        url = data.get("url", "").strip()

        # Validate URL
        if not url:
            return jsonify({
                "error": "Missing 'url' field in request body."
            }), 400

        if not is_valid_url(url):
            return jsonify({
                "error": f"Invalid URL format: '{url}'"
            }), 400

        # Extract features
        features_dict = extract_features(url)
        logger.info(f"Extracted features for URL: {url}")

        # Map our extracted features to UCI dataset feature format
        # UCI features use {-1, 0, 1} encoding:
        #   1 = legitimate indicator, 0 = suspicious, -1 = phishing indicator
        uci_features = _map_to_uci_features(features_dict)

        # Create DataFrame for prediction with proper column alignment
        feature_values = [uci_features.get(col, 0) for col in _feature_columns]

        # Create DataFrame for prediction
        X_pred = pd.DataFrame([feature_values], columns=_feature_columns)

        # Make prediction
        prediction = _model.predict(X_pred)[0]
        probabilities = _model.predict_proba(X_pred)[0]

        # Determine phishing probability
        # Model classes: 0 = legitimate, 1 = phishing
        phishing_prob = float(probabilities[1]) if len(probabilities) > 1 else float(probabilities[0])
        is_phishing = bool(prediction == 1)

        # If model predicts legitimate, confidence is (1 - phishing_prob)
        # If model predicts phishing, confidence is phishing_prob
        confidence = phishing_prob if is_phishing else (1 - phishing_prob)
        risk_level = get_risk_level(phishing_prob)

        response = {
            "url": url,
            "is_phishing": is_phishing,
            "confidence": round(confidence, 4),
            "phishing_probability": round(phishing_prob, 4),
            "risk_level": risk_level,
            "features_extracted": features_dict,
        }

        logger.info(
            f"Prediction: {'PHISHING' if is_phishing else 'LEGITIMATE'} "
            f"(confidence={confidence:.4f}, risk={risk_level}) — {url}"
        )

        return jsonify(response), 200

    except Exception as e:
        logger.exception(f"Error during prediction: {e}")
        return jsonify({
            "error": f"Internal server error: {str(e)}"
        }), 500


@app.route("/", methods=["GET"])
def index():
    """Root endpoint with API info."""
    return jsonify({
        "name": "Phishing URL Detection API",
        "version": "1.0.0",
        "endpoints": {
            "POST /predict": "Predict if a URL is phishing",
            "GET /health": "Health check",
        },
        "usage": {
            "method": "POST",
            "url": "/predict",
            "body": {"url": "https://example.com"},
        },
    })


# ── Error Handlers ────────────────────────────────────────────────────────────


@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Endpoint not found"}), 404


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({"error": "Method not allowed"}), 405


@app.errorhandler(500)
def internal_error(e):
    return jsonify({"error": "Internal server error"}), 500


# ── Main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  PHISHING URL DETECTION API")
    print("=" * 60)

    if load_model():
        print(f"\n  Model: {type(_model).__name__}")
        print(f"  Features: {len(_feature_columns)}")
        print(f"\n  Starting server on http://localhost:5000")
        print(f"  Press Ctrl+C to stop\n")
        app.run(host="0.0.0.0", port=5000, debug=False)
    else:
        print("\n[ERROR] Could not load model.")
        print("[INFO]  Please train the model first:")
        print("        python src/train_model.py")
        sys.exit(1)
