from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from password_auditor import app as password_app
from threat_lookup import app as threat_app
from log_analyzer import app as log_app


app = FastAPI(title="Blue Sentinel")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/password", password_app)
app.mount("/threat", threat_app)
app.mount("/log", log_app)

@app.get("/")
def home():
    return {
        "message": "Blue Sentinel Running",
        "modules": [
            "Password Auditor",
            "Threat Lookup"
        ]
    }
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app,host="127.0.0.1",port=8000)
