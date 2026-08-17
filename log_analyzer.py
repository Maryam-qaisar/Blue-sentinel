from fastapi import FastAPI, UploadFile, File, HTTPException
from collections import Counter
import re

app = FastAPI(title="Blue Sentinel Log Analyzer")


@app.post("/analyze-log")
async def analyze_log(file: UploadFile = File(...)):

    try:
        content = await file.read()
        text = content.decode("utf-8", errors="ignore")

        failed_logins = len(
            re.findall(
                r"failed login|authentication failed|login failed",
                text,
                re.IGNORECASE
            )
        )

        warnings = len(
            re.findall(
                r"warning",
                text,
                re.IGNORECASE
            )
        )

        errors = len(
            re.findall(
                r"error",
                text,
                re.IGNORECASE
            )
        )

        ips = re.findall(
            r"(?:\d{1,3}\.){3}\d{1,3}",
            text
        )

        ip_counter = Counter(ips)

        suspicious_ips = []

        for ip, count in ip_counter.items():
            if count >= 5:
                suspicious_ips.append({
                    "ip": ip,
                    "occurrences": count
                })

        risk_score = (
            failed_logins +
            errors * 2 +
            len(suspicious_ips) * 5
        )

        if risk_score < 10:
            risk_level = "Low"
        elif risk_score < 25:
            risk_level = "Medium"
        else:
            risk_level = "High"

        findings = []

        if failed_logins:
            findings.append(
                f"{failed_logins} failed login attempts detected"
            )

        if warnings:
            findings.append(
                f"{warnings} warning events detected"
            )

        if errors:
            findings.append(
                f"{errors} error events detected"
            )

        for item in suspicious_ips:
            findings.append(
                f"Suspicious IP {item['ip']} appeared {item['occurrences']} times"
            )

        return {
            "risk_level": risk_level,
            "failed_logins": failed_logins,
            "warnings": warnings,
            "errors": errors,
            "suspicious_ips": suspicious_ips,
            "findings": findings
        }

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=str(e)
        )