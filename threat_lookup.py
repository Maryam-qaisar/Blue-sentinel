from fastapi import FastAPI, HTTPException
from fastapi import FastAPI
from pydantic import BaseModel
import requests
import os
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="Blue Sentinel Threat Intel")
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # or specify ["http://127.0.0.1:5500"]
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_KEY = os.getenv("API_KEY")
BASE_URL = "https://api.abuseipdb.com/api/v2/check"


# Request Model
class IPRequest(BaseModel):
    ip: str


# Severity Classification
def classify_severity(score: int) -> str:
    if score == 0:
        return "Benign"
    elif score < 25:
        return "Low"
    elif score < 50:
        return "Medium"
    elif score < 75:
        return "High"
    else:
        return "Critical"


# AbuseIPDB Category Mapping (Human-readable)
CATEGORY_MAP = {
    3: "Fraud Orders",
    4: "DDoS Attack",
    5: "FTP Brute Force",
    6: "Ping of Death",
    7: "Phishing",
    8: "Fraud VoIP",
    9: "Open Proxy",
    10: "Web Spam",
    11: "Email Spam",
    12: "Blog Spam",
    13: "VPN IP",
    14: "Port Scan",
    15: "Hacking",
    16: "SQL Injection",
    17: "Spoofing",
    18: "Brute Force",
    19: "Bad Web Bot",
    20: "Exploited Host",
    21: "Web App Attack",
    22: "SSH Attack",
    23: "IoT Targeted Attack"
}


# Extract readable reasons
def extract_reasons(reports):
    reasons = set()

    for report in reports:
        categories = report.get("categories", [])
        for cat in categories:
            if cat in CATEGORY_MAP:
                reasons.add(CATEGORY_MAP[cat])

    return list(reasons)


# Root endpoint
@app.get("/")
def root():
    return {"message": "Blue Sentinel Threat Intel Running"}


# Main Threat Intel Endpoint
@app.post("/threat-intel/ip")
def threat_lookup(request: IPRequest):

    headers = {
        "Key": API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": request.ip,
        "maxAgeInDays": "90",
        "verbose": "true"
    }
    try:
        response = requests.get(BASE_URL, headers=headers, params=params)
        response.raise_for_status()
        json_data = response.json()
        data = json_data["data"]
        reasons = extract_reasons(data.get("reports", []))
        return {
            "ip": data.get("ipAddress"),
            "severity_score": data.get("abuseConfidenceScore", 0),
            "severity_level": classify_severity(data.get("abuseConfidenceScore", 0)),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "usage_type": data.get("usageType"),
            "total_reports": data.get("totalReports", 0),
            "last_reported": data.get("lastReportedAt"),
            "is_public": data.get("isPublic"),
            "is_whitelisted": data.get("isWhitelisted"),
            "threat_reasons": reasons if reasons else ["No specific abuse reports"]
            }

    except requests.exceptions.RequestException as e:
     raise HTTPException(status_code=500, detail=str(e))
    