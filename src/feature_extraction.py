"""
Feature Extraction Module for Phishing URL Detection

Extracts 14 features from a URL string for classification:
1.  url_length           — Total length of the URL
2.  num_dots             — Number of dots in the domain
3.  has_ip_address       — Whether the URL uses an IP address instead of a domain name
4.  has_at_symbol        — Presence of '@' symbol in URL
5.  has_double_slash     — Presence of '//' redirection (after protocol)
6.  has_hyphen           — Presence of '-' (hyphen) in domain
7.  num_subdomains       — Number of subdomains
8.  is_https             — Whether the URL uses HTTPS (binary)
9.  domain_age           — Domain age via WHOIS (skipped by default, returns -1)
10. has_suspicious_tld   — Whether the TLD is suspicious (.xyz, .tk, .ml, .ga, .cf, etc.)
11. url_entropy          — Shannon entropy of the URL string
12. special_char_count   — Count of special characters (?, =, &, %)
13. has_phishing_keyword — Presence of common phishing keywords
14. digit_ratio          — Ratio of digits to total URL length
"""

import re
import math
import logging
from urllib.parse import urlparse
import pandas as pd
import numpy as np

logger = logging.getLogger(__name__)

# Suspicious TLDs commonly associated with phishing
SUSPICIOUS_TLDS = {
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".buzz",
    ".club", ".work", ".date", ".racing", ".win", ".bid",
    ".stream", ".download", ".loan", ".trade", ".webcam",
    ".science", ".party", ".cricket", ".faith", ".review",
}

# Common phishing keywords found in URLs
PHISHING_KEYWORDS = [
    "login", "secure", "update", "bank", "verify", "account",
    "webscr", "signin", "confirm", "password", "credential",
    "suspend", "alert", "notification", "paypal", "apple",
    "microsoft", "netflix", "support", "service", "billing",
]


def _calculate_entropy(text):
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0
    # Count frequency of each character
    freq = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in freq.values():
        probability = count / length
        if probability > 0:
            entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def _has_ip_address(url):
    """Check if URL contains an IP address instead of a domain name."""
    # IPv4 pattern
    ipv4_pattern = r"(?:\d{1,3}\.){3}\d{1,3}"
    # IPv6 pattern (simplified)
    ipv6_pattern = r"\[?[0-9a-fA-F:]+\]?"
    # Hex-encoded IP
    hex_pattern = r"0x[0-9a-fA-F]+"

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        if re.match(ipv4_pattern, hostname):
            return 1
        if re.match(ipv6_pattern, hostname) and ":" in hostname:
            return 1
        if re.match(hex_pattern, hostname):
            return 1
    except Exception:
        pass
    return 0


def _get_domain_age(url):
    """
    Attempt to get domain age via WHOIS lookup.
    Returns -1 if lookup fails or is disabled (default behavior).
    """
    # WHOIS lookups are slow and rate-limited, disabled by default
    return -1


def extract_features(url):
    """
    Extract all 14 features from a single URL string.

    Args:
        url (str): The URL to analyze.

    Returns:
        dict: Dictionary mapping feature names to their values.
    """
    if not url or not isinstance(url, str):
        # Return zeros for invalid URLs
        return {
            "url_length": 0,
            "num_dots": 0,
            "has_ip_address": 0,
            "has_at_symbol": 0,
            "has_double_slash": 0,
            "has_hyphen": 0,
            "num_subdomains": 0,
            "is_https": 0,
            "domain_age": -1,
            "has_suspicious_tld": 0,
            "url_entropy": 0,
            "special_char_count": 0,
            "has_phishing_keyword": 0,
            "digit_ratio": 0,
        }

    url_lower = url.lower().strip()

    try:
        parsed = urlparse(url_lower if "://" in url_lower else f"http://{url_lower}")
        hostname = parsed.hostname or ""
        path_and_query = (parsed.path or "") + (parsed.query or "")
    except Exception:
        hostname = ""
        path_and_query = url_lower

    features = {}

    # 1. URL length
    features["url_length"] = len(url_lower)

    # 2. Number of dots in domain
    features["num_dots"] = hostname.count(".")

    # 3. Presence of IP address instead of domain name
    features["has_ip_address"] = _has_ip_address(url_lower)

    # 4. Presence of '@' symbol
    features["has_at_symbol"] = 1 if "@" in url_lower else 0

    # 5. Presence of '//' redirection (after the protocol://)
    # Check for '//' appearing in the URL after the initial protocol
    after_protocol = url_lower.split("://", 1)[-1] if "://" in url_lower else url_lower
    features["has_double_slash"] = 1 if "//" in after_protocol else 0

    # 6. Presence of hyphen in domain
    features["has_hyphen"] = 1 if "-" in hostname else 0

    # 7. Number of subdomains (dots in hostname minus 1 for TLD)
    parts = hostname.split(".")
    features["num_subdomains"] = max(0, len(parts) - 2)

    # 8. HTTPS vs HTTP
    features["is_https"] = 1 if url_lower.startswith("https") else 0

    # 9. Domain age
    features["domain_age"] = _get_domain_age(url_lower)

    # 10. Suspicious TLD check
    tld = ""
    if hostname and "." in hostname:
        tld = "." + hostname.split(".")[-1]
    features["has_suspicious_tld"] = 1 if tld in SUSPICIOUS_TLDS else 0

    # 11. URL entropy (Shannon entropy)
    features["url_entropy"] = _calculate_entropy(url_lower)

    # 12. Count of special characters (?, =, &, %)
    special_chars = ["?", "=", "&", "%"]
    features["special_char_count"] = sum(url_lower.count(c) for c in special_chars)

    # 13. Presence of phishing keywords
    features["has_phishing_keyword"] = 1 if any(kw in url_lower for kw in PHISHING_KEYWORDS) else 0

    # 14. Ratio of digits to total URL length
    digit_count = sum(1 for c in url_lower if c.isdigit())
    features["digit_ratio"] = round(digit_count / max(len(url_lower), 1), 4)

    return features


def batch_extract(df):
    """
    Apply feature extraction to a DataFrame.

    Smart detection: If the DataFrame already contains numeric/pre-extracted features
    (as in the UCI dataset), skip URL extraction and return the data directly.

    Args:
        df (pd.DataFrame): DataFrame with either a 'url' column (raw URLs)
                           or pre-extracted numeric features.

    Returns:
        pd.DataFrame: DataFrame with extracted/passed-through features.
    """
    # Check if data has pre-extracted numeric features (UCI dataset format)
    # The UCI Phishing Websites dataset has 30 features, all numeric (-1, 0, 1)
    url_columns = [col for col in df.columns if col.lower() in ("url", "urls", "uri")]

    if not url_columns:
        # No URL column found — assume pre-extracted features
        numeric_cols = df.select_dtypes(include=[np.number]).columns
        non_target_numeric = [c for c in numeric_cols if c.lower() not in ("result", "label", "class", "target", "phishing")]

        if len(non_target_numeric) >= 5:
            logger.info(
                f"[batch_extract] Detected pre-extracted features ({len(non_target_numeric)} numeric columns). "
                f"Skipping URL feature extraction."
            )
            print(
                f"[INFO] Detected pre-extracted features ({len(non_target_numeric)} numeric columns). "
                f"Skipping URL feature extraction."
            )
            return df

    # If we have a URL column, extract features from each URL
    url_col = url_columns[0] if url_columns else None

    if url_col:
        print(f"[INFO] Extracting features from '{url_col}' column...")
        features_list = []
        total = len(df)
        for i, url in enumerate(df[url_col]):
            if (i + 1) % 1000 == 0 or (i + 1) == total:
                print(f"[INFO] Processing {i + 1}/{total} URLs...")
            features_list.append(extract_features(str(url)))

        features_df = pd.DataFrame(features_list)
        # Copy over any non-URL columns (like target/label)
        for col in df.columns:
            if col != url_col and col not in features_df.columns:
                features_df[col] = df[col].values

        return features_df

    # Fallback: return as-is
    logger.warning("[batch_extract] Could not determine data format. Returning as-is.")
    print("[WARNING] Could not determine data format. Returning DataFrame as-is.")
    return df


if __name__ == "__main__":
    # Quick test
    test_urls = [
        "https://www.google.com",
        "http://192.168.1.1/login.php",
        "https://secure-login-update-verify.xyz/account?user=admin&pass=123",
        "http://phishing-site.tk/paypal-signin/webscr.php?cmd=login",
        "https://www.amazon.com/dp/B08N5WRWNW",
    ]

    print("=" * 70)
    print("Feature Extraction Test")
    print("=" * 70)

    for url in test_urls:
        features = extract_features(url)
        print(f"\nURL: {url}")
        for name, value in features.items():
            print(f"  {name:25s}: {value}")
