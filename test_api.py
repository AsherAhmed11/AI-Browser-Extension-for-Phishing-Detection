"""Quick API test script."""
import requests
import json

BASE = "http://localhost:5000"

tests = [
    ("Safe URL (Google)", "https://www.google.com"),
    ("Safe URL (GitHub)", "https://github.com"),
    ("Safe URL (Amazon)", "https://www.amazon.com/dp/B08N5WRWNW"),
    ("Suspicious URL (IP)", "http://192.168.1.1/login-secure-update.php"),
    ("Phishy URL", "http://secure-login-paypal-verify.xyz/account/webscr?cmd=signin&dispatch=update"),
    ("Phishy URL 2", "http://update-your-bank-account.tk/verify?user=admin&pass=123%20test"),
]

for name, url in tests:
    print(f"\n=== {name} ===")
    print(f"  URL: {url}")
    try:
        r = requests.post(f"{BASE}/predict", json={"url": url}, timeout=5)
        d = r.json()
        if r.status_code == 200:
            print(f"  Phishing: {d['is_phishing']}")
            print(f"  Confidence: {d['confidence']}")
            print(f"  Risk Level: {d['risk_level']}")
            print(f"  Phishing Prob: {d['phishing_probability']}")
        else:
            print(f"  Error: {d.get('error', 'Unknown')}")
    except Exception as e:
        print(f"  Failed: {e}")

print("\n\nAll tests completed!")
