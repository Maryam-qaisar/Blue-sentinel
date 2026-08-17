from fastapi import FastAPI
import re
import hashlib
import httpx
from pydantic import BaseModel 

app = FastAPI()
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
@app.get("/check/{password}")
async def check_pwned(password: str) -> int:
    
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    async with httpx.AsyncClient() as client:
        response = await client.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"Add-Padding": "true"},  # Hides traffic patterns
        )
        response.raise_for_status()

    for line in response.text.splitlines():
        hash_suffix, count = line.split(":")
        if hash_suffix == suffix:
            return int(count)
    return 0


def check_password_strength(password: str, pwned_count: int = 0):
    score = 0
    feedback = []

    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Password should be at least 8 characters long")

    if re.search("[A-Z]", password):
        score += 1
    else:
        feedback.append("Add at least one uppercase letter")

    if re.search("[a-z]", password):
        score += 1
    else:
        feedback.append("Add at least one lowercase letter")

    if re.search("[0-9]", password):
        score += 1
    else:
        feedback.append("Add at least one number")

    if re.search("[@#$%^&*]", password):
        score += 1
    else:
        feedback.append("Add at least one special character")

    # Penalize breached passwords
    breached = pwned_count > 0
    if breached:
        score = max(0, score - 2)
        feedback.append(
            f"This password has appeared in {pwned_count:,} data breach(es) — avoid using it"
        )

    return {
        "score": score,
        "strength": (
            "Weak" if score <= 2 else
            "Medium" if score <= 4 else
            "Strong"
        ),
        "feedback": feedback,
        "breached": breached,
        "breach_count": pwned_count,
    }


@app.get("/")
def home():
    return {"message": "Blue Sentinel is running"}

class PasswordRequest(BaseModel):
    password: str

@app.post("/check-password")
async def check_password(req: PasswordRequest):
    pwned_count = await check_pwned(req.password)
    return check_password_strength(req.password, pwned_count)
