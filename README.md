# PhishGuard — AI Browser Extension for Phishing Detection

> Real-time AI-powered phishing URL detection using Machine Learning and a Chrome browser extension.

## 🏗️ Project Structure

```
AI Project/
├── data/                          # Dataset management
│   ├── raw/phishing_dataset.csv   # Cached UCI dataset
│   └── download_data.py           # Auto-download script
├── src/                           # ML source code
│   ├── feature_extraction.py      # 14-feature URL extraction
│   └── train_model.py             # Training pipeline (RF, GBM, LR)
├── models/                        # Trained model artifacts
│   ├── phishing_model.pkl         # Best model (joblib)
│   └── feature_columns.json       # Feature column order
├── reports/                       # Training reports
│   └── feature_importance.png     # Feature importance chart
├── api/                           # REST API
│   ├── app.py                     # Flask server
│   └── requirements.txt           # Python dependencies
├── extension/                     # Browser extension
│   ├── manifest.json              # Chrome MV3 manifest
│   ├── popup.html/css/js          # Extension popup UI
│   ├── background.js              # Service worker
│   ├── content.js                 # Content script
│   └── icons/                     # Extension icons
├── requirements.txt               # Root Python dependencies
└── README.md                      # This file
```

## 🚀 Quick Start

### 1. Install Python Dependencies

```bash
cd "AI Project"
pip install -r requirements.txt
```

### 2. Download Dataset & Train Model

```bash
python src/train_model.py
```

This will:
- Download the UCI Phishing Websites dataset (11,055 samples, 30 features)
- Train 3 classifiers (Random Forest, Gradient Boosting, Logistic Regression)
- Evaluate and compare all models
- Save the best model to `models/phishing_model.pkl`

### 3. Start the API Server

```bash
python api/app.py
```

The API will run at `http://localhost:5000`.

### 4. Install the Browser Extension

1. Open Chrome and go to `chrome://extensions/`
2. Enable **Developer mode** (toggle in top-right corner)
3. Click **Load unpacked**
4. Select the `extension/` folder from this project
5. The PhishGuard icon will appear in your toolbar

## 📡 API Endpoints

### `POST /predict`
```json
// Request
{ "url": "https://example.com" }

// Response
{
  "url": "https://example.com",
  "is_phishing": false,
  "confidence": 0.92,
  "risk_level": "low",
  "phishing_probability": 0.08,
  "features_extracted": { ... }
}
```

### `GET /health`
```json
{ "status": "ok", "model_loaded": true }
```

## 🧠 ML Models

| Model | Accuracy | F1-Score | ROC-AUC |
|-------|----------|----------|---------|
| Random Forest | ~96% | ~96% | ~99% |
| Gradient Boosting | ~95% | ~95% | ~98% |
| Logistic Regression | ~92% | ~92% | ~97% |

## 🔐 Features Extracted from URLs

1. URL length
2. Number of dots in domain
3. IP address presence
4. `@` symbol presence
5. `//` redirection
6. Hyphen in domain
7. Number of subdomains
8. HTTPS flag
9. Domain age (skippable)
10. Suspicious TLD detection
11. Shannon entropy
12. Special character count
13. Phishing keyword detection
14. Digit-to-length ratio

## ⚙️ Tech Stack

- **ML**: Python, scikit-learn, Pandas, NumPy
- **API**: Flask, Flask-CORS, Flask-Limiter
- **Extension**: JavaScript, Chrome Manifest V3
- **Dataset**: UCI Phishing Websites (ID: 327)
