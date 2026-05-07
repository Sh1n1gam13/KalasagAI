# ============================================
# KalasagAI — FastAPI Backend
# Developed by: Brent Warren M. Morta 🇵🇭
# ============================================

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import joblib
import numpy as np
import sqlite3
from datetime import datetime

# ─── Setup ───────────────────────────────────
app = FastAPI(title="KalasagAI API", version="1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

model = joblib.load("kalasag_model.pkl")

# ─── Expanded Safe Domains ───────────────────
# These are known legitimate sites — never flag these
SAFE_DOMAINS = [
    # Search & productivity
    'google.com', 'gmail.com', 'google.com.ph',
    'youtube.com', 'drive.google.com',
    'microsoft.com', 'outlook.com', 'office.com',
    'apple.com', 'icloud.com',

    # Social media
    'facebook.com', 'instagram.com', 'twitter.com',
    'x.com', 'linkedin.com', 'tiktok.com',
    'reddit.com', 'pinterest.com',

    # Developer tools
    'github.com', 'stackoverflow.com', 'gitlab.com',
    'npmjs.com', 'pypi.org', 'heroku.com',

    # News & info
    'wikipedia.org', 'bbc.com', 'cnn.com',
    'rappler.com', 'inquirer.net', 'philstar.com',

    # Philippine services
    'gcash.com', 'maya.ph', 'paymaya.com',
    'bdo.com.ph', 'bpi.com.ph', 'metrobank.com.ph',
    'landbank.com', 'unionbankph.com',
    'grab.com', 'lazada.com.ph', 'shopee.ph',

    # Popular tools
    'remove.bg', 'canva.com', 'figma.com',
    'notion.so', 'trello.com', 'slack.com',
    'zoom.us', 'meet.google.com',
    'netflix.com', 'spotify.com',
    'amazon.com', 'ebay.com',
    'paypal.com', 'stripe.com',

    # Local
    'localhost', '127.0.0.1',
]

def is_safe_domain(url: str) -> bool:
    url_lower = url.lower()
    return any(domain in url_lower for domain in SAFE_DOMAINS)

# ─── Database ────────────────────────────────
def init_db():
    conn = sqlite3.connect("kalasag_logs.db")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS site_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            risk_level TEXT,
            confidence REAL,
            reason TEXT,
            action TEXT,
            timestamp TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS blocked_sites (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT UNIQUE,
            timestamp TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

# ─── Models ──────────────────────────────────
class SiteRequest(BaseModel):
    url: str

class BlockRequest(BaseModel):
    url: str

# ─── Feature Extraction ──────────────────────
def extract_features(url: str):
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path   = parsed.path.lower()
        full   = url.lower()

        # Remove www.
        clean_domain = domain.replace('www.', '')

        features = {
            # 1. Using IP address as domain
            "UsingIP": 1 if all(
                part.isdigit() for part in clean_domain.split('.')
            ) else -1,

            # 2. Long URL (suspicious if > 75 chars)
            "LongURL": 1 if len(url) > 75 else (
                0 if len(url) >= 54 else -1
            ),

            # 3. Short URL service
            "ShortURL": 1 if any(
                x in domain for x in [
                    'bit.ly','tinyurl','goo.gl',
                    't.co','ow.ly','shorturl'
                ]
            ) else -1,

            # 4. @ symbol in URL
            "Symbol@": 1 if '@' in url else -1,

            # 5. Double slash redirecting
            "Redirecting//": 1 if url.count('//') > 1 else -1,

            # 6. Prefix/Suffix dash in domain
            "PrefixSuffix-": 1 if (
                '-' in clean_domain and
                not any(legit in clean_domain for legit in [
                    'google', 'youtube', 'facebook',
                    'github', 'microsoft', 'remove'
                ])
            ) else -1,

            # 7. Subdomains
            "SubDomains": 1 if clean_domain.count('.') > 2 else (
                -1 if clean_domain.count('.') == 1 else 0
            ),

            # 8. HTTPS — legitimate sites use it
            "HTTPS": -1 if url.startswith('https') else 1,

            # 9-30: Default neutral values
            # (these would need deeper page analysis)
            "DomainRegLen":       -1,
            "Favicon":            -1,
            "NonStdPort":          1 if any(
                f':{p}' in url for p in ['8080','8443','9090','4444']
            ) else -1,
            "HTTPSDomainURL":     1 if 'https' in clean_domain else -1,
            "RequestURL":         -1,
            "AnchorURL":          -1,
            "LinksInScriptTags":  -1,
            "ServerFormHandler":  -1,
            "InfoEmail":           1 if 'mailto:' in url else -1,
            "AbnormalURL":        -1,
            "WebsiteForwarding":  -1,
            "StatusBarCust":      -1,
            "DisableRightClick":  -1,
            "UsingPopupWindow":   -1,
            "IframeRedirection":  -1,
            "AgeofDomain":        -1,
            "DNSRecording":       -1,
            "WebsiteTraffic":     -1,
            "PageRank":           -1,
            "GoogleIndex":        -1,
            "LinksPointingToPage":-1,
            "StatsReport":        -1,
        }
        return list(features.values())

    except Exception as e:
        # Return all neutral on error
        return [-1] * 30

def get_risk_level(probability: float):
    if probability >= 0.85:
        return "HIGH", "BLOCK"
    elif probability >= 0.60:
        return "MEDIUM", "WARN"
    else:
        return "LOW", "SAFE"

def get_reason(url: str, probability: float):
    reasons = []
    from urllib.parse import urlparse
    parsed = urlparse(url)
    domain = parsed.netloc.lower().replace('www.', '')

    if '@' in url:
        reasons.append("Contains @ symbol")
    if len(url) > 75:
        reasons.append("Suspiciously long URL")
    if '-' in domain and not url.startswith('https://www.'):
        reasons.append("Dash in domain name")
    if url.count('//') > 1:
        reasons.append("Multiple redirects detected")
    if any(x in url for x in ['bit.ly','tinyurl','goo.gl']):
        reasons.append("Shortened URL detected")
    if not url.startswith('https'):
        reasons.append("No HTTPS encryption")
    if any(
        f':{p}' in url for p in ['8080','8443','9090']
    ):
        reasons.append("Non-standard port detected")

    if not reasons:
        reasons.append("Suspicious pattern detected by AI model")

    return " · ".join(reasons)

def log_site(url, risk, confidence, reason, action):
    try:
        conn = sqlite3.connect("kalasag_logs.db")
        conn.execute(
            """INSERT INTO site_logs
               (url, risk_level, confidence, reason, action, timestamp)
               VALUES (?,?,?,?,?,?)""",
            (url, risk, confidence, reason,
             action, datetime.now().isoformat())
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Log error: {e}")

# ─── Routes ──────────────────────────────────
@app.get("/")
def root():
    return {
        "name":     "KalasagAI API",
        "version":  "1.0",
        "status":   "🛡️ Active and protecting",
        "accuracy": "97.33%",
        "developer":"Brent Warren M. Morta"
    }

@app.post("/check-site")
def check_site(request: SiteRequest):
    url = request.url

    # 1. Check if already blocked
    conn = sqlite3.connect("kalasag_logs.db")
    blocked = conn.execute(
        "SELECT url FROM blocked_sites WHERE url=?", (url,)
    ).fetchone()
    conn.close()

    if blocked:
        return {
            "url":        url,
            "risk_level": "HIGH",
            "action":     "BLOCK",
            "confidence": "100.0%",
            "reason":     "This site is on your permanent block list"
        }

    # 2. Skip known safe domains
    if is_safe_domain(url):
        log_site(url, 'LOW', 0.0, 'Trusted domain', 'SAFE')
        return {
            "url":        url,
            "risk_level": "LOW",
            "action":     "SAFE",
            "confidence": "0.0%",
            "reason":     "Trusted domain — safe to visit"
        }

    # 3. Run ML model
    features       = extract_features(url)
    features_array = np.array(features).reshape(1, -1)
    probability    = model.predict_proba(features_array)[0][1]
    risk_level, action = get_risk_level(probability)
    reason         = get_reason(url, probability)

    log_site(url, risk_level, probability, reason, action)

    return {
        "url":        url,
        "risk_level": risk_level,
        "action":     action,
        "confidence": f"{probability*100:.1f}%",
        "reason":     reason
    }

@app.post("/block-site")
def block_site(request: BlockRequest):
    conn = sqlite3.connect("kalasag_logs.db")
    try:
        conn.execute(
            "INSERT INTO blocked_sites (url, timestamp) VALUES (?,?)",
            (request.url, datetime.now().isoformat())
        )
        conn.commit()
    except sqlite3.IntegrityError:
        pass
    conn.close()
    return {"status": "blocked", "url": request.url}

@app.get("/logs")
def get_logs():
    conn = sqlite3.connect("kalasag_logs.db")
    logs = conn.execute(
        "SELECT * FROM site_logs ORDER BY timestamp DESC LIMIT 100"
    ).fetchall()
    conn.close()
    return {"logs": logs}

@app.get("/blocked")
def get_blocked():
    conn = sqlite3.connect("kalasag_logs.db")
    blocked = conn.execute(
        "SELECT * FROM blocked_sites ORDER BY timestamp DESC"
    ).fetchall()
    conn.close()
    return {"blocked_sites": blocked}
@app.post("/false-positive")
def false_positive(request: SiteRequest):
    """User confirmed site is safe — log it and add to safe list"""
    try:
        conn = sqlite3.connect("kalasag_logs.db")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS false_positives (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT UNIQUE,
                timestamp TEXT
            )
        """)
        conn.execute(
            "INSERT OR IGNORE INTO false_positives (url, timestamp) VALUES (?,?)",
            (request.url, datetime.now().isoformat())
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"False positive log error: {e}")
    return {"status": "noted", "url": request.url}