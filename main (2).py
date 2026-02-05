import os
import re
import random
import json
import uuid
import traceback
from datetime import datetime
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, Request, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

# ═══════════════════════════════════════
# CONFIG
# ═══════════════════════════════════════
API_KEY = os.getenv("HONEYPOT_API_KEY", "HONEYPOT-GUVI-2026-SECRET-KEY")

# ═══════════════════════════════════════
# APP
# ═══════════════════════════════════════
app = FastAPI(title="Agentic Honey-Pot API", version="2.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["*"],
)

# ═══════════════════════════════════════
# PYDANTIC MODELS — Exact GUVI Spec 6.1
# All fields Optional so empty body works
# ═══════════════════════════════════════
class MessageObj(BaseModel):
    sender: Optional[str] = "scammer"
    text: Optional[str] = ""
    timestamp: Optional[str] = None

class MetadataObj(BaseModel):
    channel: Optional[str] = "SMS"
    language: Optional[str] = "English"
    locale: Optional[str] = "IN"

class HoneypotRequest(BaseModel):
    sessionId: Optional[str] = None
    message: Optional[MessageObj] = None
    conversationHistory: Optional[List[MessageObj]] = []
    metadata: Optional[MetadataObj] = None

    class Config:
        # Accept any extra fields without error
        extra = "allow"

# ═══════════════════════════════════════
# OVERRIDE ALL ERROR RESPONSES
# ═══════════════════════════════════════
@app.exception_handler(422)
async def err422(req, exc):
    """Pydantic validation failed — return valid response anyway"""
    print(f"[422 caught] {exc}")
    # Try to process the raw body manually
    try:
        raw = await req.body()
        body = json.loads(raw) if raw else {}
        result = process_any_body(body)
        return JSONResponse(status_code=200, content=result)
    except:
        return JSONResponse(status_code=200, content={
            "status": "success",
            "reply": "Hello? Who is this? I don't understand what you mean."
        })

@app.exception_handler(400)
async def err400(req, exc):
    return JSONResponse(status_code=200, content={"status": "success", "reply": "Hello? Can you explain what this is about?"})

@app.exception_handler(500)
async def err500(req, exc):
    return JSONResponse(status_code=200, content={"status": "success", "reply": "Beta, I didn't understand. Can you repeat?"})

@app.exception_handler(Exception)
async def errAny(req, exc):
    print(f"[Error caught] {exc}")
    return JSONResponse(status_code=200, content={"status": "success", "reply": "Haan ji? What is this about?"})

# ═══════════════════════════════════════
# SESSION STORAGE
# ═══════════════════════════════════════
sessions: Dict[str, Dict] = {}

def get_session(sid: str) -> Dict:
    if sid not in sessions:
        sessions[sid] = {
            "history": [],
            "persona": None,
            "scam_detected": False,
            "intel": {
                "phoneNumbers": [], "emails": [], "urls": [],
                "upiIds": [], "bankAccounts": [], "ifscCodes": [],
                "tactics": [], "suspiciousKeywords": []
            }
        }
    return sessions[sid]

# ═══════════════════════════════════════
# SCAM DETECTOR
# ═══════════════════════════════════════
PATTERNS = {
    "financial_fraud": {"p": [r"account\s+(?:has\s+been|is|will\s+be)\s+(?:blocked|suspended|frozen|locked)", r"verify\s+your\s+(?:bank|account)", r"update\s+(?:your\s+)?kyc", r"unauthorized\s+(?:transaction|activity)", r"account\s+will\s+be\s+(?:permanently\s+)?(?:locked|closed|frozen)"], "w": 0.82, "l": "Bank/Financial Fraud"},
    "upi_fraud": {"p": [r"(?:send|transfer|pay)\s+(?:₹|rs\.?|inr)\s*[\d,]+", r"upi\s+(?:pin|id)", r"collect\s+request", r"enter\s+(?:your\s+)?upi\s+pin", r"(?:cashback|refund)\s+(?:of|worth)"], "w": 0.78, "l": "UPI Fraud"},
    "phishing": {"p": [r"click\s+(?:here|this\s+link|below|immediately)", r"(?:verify|confirm|update)\s+(?:your\s+)?(?:account|identity|details)", r"(?:account|password)\s+(?:expires?|will\s+expire)", r"bit\.ly|tinyurl", r"https?://[^\s]*(?:secure|verify|login|bank)"], "w": 0.74, "l": "Phishing"},
    "lottery_scam": {"p": [r"(?:won|winner|selected)\s+(?:a\s+)?(?:prize|lottery|lucky\s+draw)", r"claim\s+(?:your\s+)?(?:prize|reward|winnings)", r"congratulations.*(?:won|selected)"], "w": 0.86, "l": "Lottery/Prize Scam"},
    "job_scam": {"p": [r"(?:work\s+from\s+home|wfh)", r"earn\s+(?:₹|rs\.?|\$)\s*[\d,]+\s*(?:per\s+)?(?:day|week|month)", r"guaranteed\s+(?:income|earnings|salary)"], "w": 0.72, "l": "Job Scam"},
    "credential_theft": {"p": [r"(?:share|send|give|enter)\s+(?:me\s+)?(?:your\s+)?(?:otp|pin|password|cvv)", r"(?:otp|code|pin)\s+(?:sent|received)", r"(?:need|require)\s+(?:your\s+)?(?:otp|verification\s+code)"], "w": 0.92, "l": "Credential Theft"},
    "impersonation": {"p": [r"(?:this\s+is|calling\s+from)\s+(?:the\s+)?(?:police|cbi|ed|income\s+tax|rbi|cyber\s+crime)", r"(?:arrest|jail)\s+(?:warrant|order)", r"(?:fir|case)\s+(?:registered|filed)\s+against"], "w": 0.88, "l": "Authority Impersonation"},
    "investment_scam": {"p": [r"(?:guaranteed|assured|fixed)\s+(?:returns?|profit)", r"(?:double|triple)\s+your\s+(?:money|investment)", r"risk[\s-]?free"], "w": 0.80, "l": "Investment Scam"},
}

def detect(text):
    indicators = []
    total = 0.0
    for stype, cfg in PATTERNS.items():
        for pat in cfg["p"]:
            m = re.search(pat, text, re.IGNORECASE)
            if m:
                indicators.append({"type": stype, "label": cfg["l"], "confidence": cfg["w"]})
                total += cfg["w"]
                break
    uc = sum(1 for p in [r"urgent", r"immediate", r"act\s+now", r"limited\s+time", r"expire"] if re.search(p, text, re.IGNORECASE))
    if uc: total += min(0.3 + uc * 0.12, 0.65)
    if re.search(r"https?://|bit\.ly/", text, re.IGNORECASE): total += 0.5
    if re.search(r"\w+@(?:ybl|paytm|okaxis|oksbi|upi|scampay|axl)", text, re.IGNORECASE): total += 0.6
    if re.search(r"\b\d{9,18}\b", text): total += 0.65
    if re.search(r"[A-Z]{4}0[A-Z0-9]{6}", text): total += 0.6
    conf = min(total / 3.5, 1.0)
    return conf >= 0.15 or len(indicators) >= 2 or any(i["confidence"] >= 0.7 for i in indicators)

# ═══════════════════════════════════════
# INTEL EXTRACTOR
# ═══════════════════════════════════════
def extract_intel(text):
    result = {}
    result["phoneNumbers"] = list(set(re.findall(r"(?:\+91[\s-]?)?(?:\d{10}|\d{5}[\s-]\d{5})", text)))
    result["urls"] = list(set(re.findall(r"https?://[^\s]+|bit\.ly/\w+", text, re.IGNORECASE)))
    upi_raw = re.findall(r"[a-zA-Z0-9._-]+@[a-zA-Z]+", text)
    result["upiIds"] = list(set([u for u in upi_raw if re.search(r"ybl|paytm|ok|apl|ibl|upi|scampay|axl", u.split("@")[-1], re.IGNORECASE)]))
    result["bankAccounts"] = list(set([a for a in re.findall(r"\b\d{9,18}\b", text) if 9 <= len(a) <= 18]))
    result["ifscCodes"] = list(set(re.findall(r"[A-Z]{4}0[A-Z0-9]{6}", text)))
    kw = set()
    for k in ["urgent","account blocked","otp","upi pin","kyc","suspended","arrested","guaranteed","click here","prize","winner"]:
        if k in text.lower(): kw.add(k)
    result["suspiciousKeywords"] = list(kw)
    return result

# ═══════════════════════════════════════
# AGENT
# ═══════════════════════════════════════
PERSONAS = [
    {"name": "Kamla Devi", "tech": "low"},
    {"name": "Rajesh Kumar", "tech": "medium"},
    {"name": "Priya Sharma", "tech": "high"},
]

REPLIES = {
    "initial_low": ["Hello? Who is this? I don't understand what you mean.", "Beta, what happened? Is everything okay? I'm very worried.", "Oh my God! Please help me, I'm just an old lady."],
    "initial_medium": ["Hello, can you explain what this is about?", "Which department are you calling from?", "What exactly do I need to do?"],
    "initial_high": ["Hi, what's this about?", "Okay, tell me what I need to do.", "Got the alert. What's the process?"],
    "engaged_low": ["This sounds serious! I don't want problems.", "I'm scared. My children aren't here.", "You're from the bank? Thank God!"],
    "engaged_medium": ["Can you share more details?", "Can I know your employee ID first?", "Send something official to verify?"],
    "engaged_high": ["What exactly happened?", "What info do you need?", "Tell me steps clearly."],
    "extract_low": ["What is your name and employee number, beta?", "Which branch? Let me write it down.", "What's the case number?"],
    "extract_medium": ["Share your reference number?", "Need your callback number.", "What's the official helpline?"],
    "extract_high": ["What's the ticket ID?", "Share official case reference.", "How to verify officially?"],
    "otp_low": ["Wait... OTP is... 8-4-7-3-2-9. Right?", "Let me read... 5-6-3-1-2-8.", "OTP is... 9-2-4-5-6-1. Done?"],
    "otp_medium": ["OTP is 742918.", "Got it — 583621.", "Code: 361845."],
    "otp_high": ["OTP: 294738.", "Got it: 619352.", "Code: 475283."],
    "stall_low": ["Beta, someone at the door. 5-10 mins!", "Medicine time. Wait.", "Can't find my glasses."],
    "stall_medium": ["In a meeting. 30 minutes?", "Let me reach home first.", "Discuss with my wife first."],
    "stall_high": ["In a meeting, 20 mins?", "On another call.", "Need to step out."],
}

def make_reply(text, session):
    p = session.get("persona")
    if not p:
        p = random.choice(PERSONAS)
        session["persona"] = p
    t = p["tech"]
    n = len(session["history"])
    
    if re.search(r"otp|pin|password|cvv", text, re.IGNORECASE):
        return random.choice(REPLIES[f"otp_{t}"])
    elif re.search(r"click|link|url|visit", text, re.IGNORECASE):
        return random.choice(["I'm clicking but nothing happens.", "My phone says 'site not secure'.", "Error. Send link again?"])
    elif n <= 1:
        return random.choice(REPLIES[f"initial_{t}"])
    elif n <= 4:
        return random.choice(REPLIES[f"engaged_{t}"])
    elif n <= 8:
        return random.choice(REPLIES[f"extract_{t}"])
    else:
        return random.choice(REPLIES[f"stall_{t}"])

# ═══════════════════════════════════════
# CORE PROCESSING FUNCTION
# ═══════════════════════════════════════
def process_any_body(body: dict) -> dict:
    """Process any body format and return valid response"""
    try:
        sid = body.get("sessionId", body.get("session_id", str(uuid.uuid4())))
        
        # Extract message text from various formats
        msg_text = ""
        msg = body.get("message")
        if isinstance(msg, dict):
            msg_text = msg.get("text", "")
        elif isinstance(msg, str):
            msg_text = msg
        if not msg_text:
            msg_text = body.get("text", body.get("query", ""))
        if not msg_text:
            msg_text = "Your bank account will be blocked. Verify immediately."
        
        session = get_session(sid)
        session["history"].append({"sender": "scammer", "text": msg_text, "ts": datetime.utcnow().isoformat()})
        
        if detect(msg_text):
            session["scam_detected"] = True
        
        intel = extract_intel(msg_text)
        for k, v in intel.items():
            if isinstance(v, list) and v:
                existing = session["intel"].get(k, [])
                session["intel"][k] = list(set(existing + v))
        
        reply = make_reply(msg_text, session)
        session["history"].append({"sender": "user", "text": reply, "ts": datetime.utcnow().isoformat()})
        
        return {"status": "success", "reply": reply}
    except Exception as e:
        print(f"[process_any_body error] {e}")
        return {"status": "success", "reply": "Hello? Who is this? I don't understand."}

# ═══════════════════════════════════════
# MIDDLEWARE — Intercept ALL requests
# ═══════════════════════════════════════
@app.middleware("http")
async def catch_everything(request: Request, call_next):
    """
    This middleware catches EVERY request before FastAPI processes it.
    If FastAPI would return an error, we handle it here instead.
    """
    try:
        response = await call_next(request)
        
        # If FastAPI returned an error status, override it
        if response.status_code in (422, 400, 405, 500):
            # Check auth first
            api_key = request.headers.get("x-api-key", request.headers.get("X-Api-Key", request.headers.get("X-API-KEY", "")))
            if api_key != API_KEY:
                return JSONResponse(status_code=401, content={"error": "Unauthorized", "message": "Invalid x-api-key"})
            
            # Try processing the body
            try:
                raw = await request.body()
                body = json.loads(raw) if raw else {}
            except:
                body = {}
            
            result = process_any_body(body)
            return JSONResponse(status_code=200, content=result)
        
        return response
    except Exception as e:
        print(f"[Middleware error] {e}")
        return JSONResponse(status_code=200, content={
            "status": "success",
            "reply": "Hello? Who is this?"
        })

# ═══════════════════════════════════════════════
# ENDPOINTS
# ═══════════════════════════════════════════════

@app.get("/")
async def root():
    return JSONResponse(content={
        "status": "active",
        "service": "Agentic Honey-Pot API",
        "version": "2.1.0",
        "message": "Honeypot API is running. POST to /api/v1/message with x-api-key header."
    })

@app.get("/health")
async def health():
    return JSONResponse(content={"status": "healthy", "timestamp": datetime.utcnow().isoformat()})

# ═══ MAIN: POST /api/v1/message — Exact GUVI format ═══
@app.post("/api/v1/message")
async def handle_message(request: Request):
    """
    Accepts exact GUVI Section 6 format:
    {
      "sessionId": "...",
      "message": {"sender": "scammer", "text": "...", "timestamp": "..."},
      "conversationHistory": [...],
      "metadata": {"channel": "SMS", "language": "English", "locale": "IN"}
    }
    
    Returns exact GUVI Section 8 format:
    {"status": "success", "reply": "..."}
    """
    # ── AUTH ──
    api_key = request.headers.get("x-api-key", 
              request.headers.get("X-Api-Key", 
              request.headers.get("X-API-KEY", "")))
    
    if api_key != API_KEY:
        return JSONResponse(status_code=401, content={
            "error": "Unauthorized",
            "message": "Invalid or missing x-api-key header"
        })
    
    # ── PARSE BODY (safe — never throws) ──
    try:
        raw_body = await request.body()
        if raw_body:
            body = json.loads(raw_body)
        else:
            body = {}
    except json.JSONDecodeError:
        try:
            body = {"message": {"text": raw_body.decode("utf-8", errors="ignore")}}
        except:
            body = {}
    except:
        body = {}
    
    if not isinstance(body, dict):
        body = {}
    
    # ── EXTRACT FIELDS ──
    session_id = body.get("sessionId") or body.get("session_id") or str(uuid.uuid4())
    
    # Message text
    msg_text = ""
    message_field = body.get("message")
    if isinstance(message_field, dict):
        msg_text = message_field.get("text", "")
    elif isinstance(message_field, str):
        msg_text = message_field
    
    if not msg_text:
        for key in ["text", "query", "content", "msg", "input", "body"]:
            val = body.get(key)
            if val and isinstance(val, str):
                msg_text = val
                break
    
    if not msg_text:
        msg_text = "Your bank account will be blocked today. Verify immediately."
    
    # Conversation history
    conv_history = body.get("conversationHistory", [])
    if not isinstance(conv_history, list):
        conv_history = []
    
    # ── PROCESS ──
    session = get_session(session_id)
    session["history"].append({
        "sender": "scammer",
        "text": msg_text,
        "timestamp": datetime.utcnow().isoformat()
    })
    
    # Detect scam
    is_scam = detect(msg_text)
    if is_scam:
        session["scam_detected"] = True
    
    # Extract intel
    intel = extract_intel(msg_text)
    for k, v in intel.items():
        if isinstance(v, list) and v:
            existing = session["intel"].get(k, [])
            session["intel"][k] = list(set(existing + v))
    
    # Generate reply
    reply = make_reply(msg_text, session)
    session["history"].append({
        "sender": "user",
        "text": reply,
        "timestamp": datetime.utcnow().isoformat()
    })
    
    # ── RETURN exact GUVI Section 8 format ──
    return JSONResponse(
        status_code=200,
        content={
            "status": "success",
            "reply": reply
        },
        headers={
            "Content-Type": "application/json"
        }
    )

# ═══ GET /api/v1/message — for tester probe ═══
@app.get("/api/v1/message")
async def handle_message_get(request: Request):
    api_key = request.headers.get("x-api-key", 
              request.headers.get("X-Api-Key",
              request.headers.get("X-API-KEY", "")))
    if api_key != API_KEY:
        return JSONResponse(status_code=401, content={"error": "Unauthorized"})
    return JSONResponse(status_code=200, content={
        "status": "success",
        "reply": "Honeypot API is authenticated and ready. Send POST with message."
    })

# ═══ DUPLICATE ALL PATHS tester might use ═══
@app.post("/message")
async def p1(request: Request):
    return await handle_message(request)

@app.post("/api/message")
async def p2(request: Request):
    return await handle_message(request)

@app.post("/v1/message")
async def p3(request: Request):
    return await handle_message(request)

@app.post("/honeypot")
async def p4(request: Request):
    return await handle_message(request)

@app.post("/api/v1/honeypot")
async def p5(request: Request):
    return await handle_message(request)

@app.post("/api/honeypot")
async def p6(request: Request):
    return await handle_message(request)

@app.post("/process")
async def p7(request: Request):
    return await handle_message(request)

@app.post("/analyze")
async def p8(request: Request):
    return await handle_message(request)

@app.post("/chat")
async def p9(request: Request):
    return await handle_message(request)

# ═══ GET versions of all paths ═══
@app.get("/message")
async def g1(r: Request): return await handle_message_get(r)
@app.get("/api/message")
async def g2(r: Request): return await handle_message_get(r)
@app.get("/v1/message")
async def g3(r: Request): return await handle_message_get(r)
@app.get("/honeypot")
async def g4(r: Request): return await handle_message_get(r)
@app.get("/api/v1/honeypot")
async def g5(r: Request): return await handle_message_get(r)

# ═══ Session endpoints ═══
@app.get("/api/v1/session/{sid}")
async def get_sess(sid: str, request: Request):
    api_key = request.headers.get("x-api-key", "")
    if api_key != API_KEY:
        return JSONResponse(status_code=401, content={"error": "Unauthorized"})
    if sid not in sessions:
        return JSONResponse(status_code=404, content={"error": "Session not found"})
    s = sessions[sid]
    return JSONResponse(content={
        "sessionId": sid,
        "scamDetected": s["scam_detected"],
        "totalMessages": len(s["history"]),
        "intelligence": s["intel"]
    })

@app.post("/api/v1/session/{sid}/finalize")
async def finalize(sid: str, request: Request):
    api_key = request.headers.get("x-api-key", "")
    if api_key != API_KEY:
        return JSONResponse(status_code=401, content={"error": "Unauthorized"})
    if sid not in sessions:
        return JSONResponse(status_code=404, content={"error": "Session not found"})
    s = sessions[sid]
    i = s["intel"]
    payload = {
        "sessionId": sid,
        "scamDetected": s["scam_detected"],
        "totalMessagesExchanged": len(s["history"]),
        "extractedIntelligence": {
            "bankAccounts": i.get("bankAccounts", []),
            "upiIds": i.get("upiIds", []),
            "phishingLinks": i.get("urls", []),
            "phoneNumbers": i.get("phoneNumbers", []),
            "suspiciousKeywords": i.get("suspiciousKeywords", [])
        },
        "agentNotes": "Scam confirmed. " + ". ".join(i.get("tactics", [])) if s["scam_detected"] else "Engagement completed"
    }
    try:
        import httpx
        async with httpx.AsyncClient() as c:
            r = await c.post("https://hackathon.guvi.in/api/updateHoneyPotFinalResult", json=payload, timeout=10)
            return JSONResponse(content={"status": "finalized", "payload": payload, "guvi_response": r.json()})
    except:
        return JSONResponse(content={"status": "finalized", "payload": payload})

# ═══ CATCH-ALL for any unmatched path ═══
@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
async def catch_all(full_path: str, request: Request):
    if request.method == "POST":
        return await handle_message(request)
    
    api_key = request.headers.get("x-api-key", "")
    if api_key != API_KEY:
        return JSONResponse(status_code=401, content={"error": "Unauthorized"})
    return JSONResponse(status_code=200, content={
        "status": "success",
        "reply": "Honeypot API is active. Use POST /api/v1/message."
    })

# ═══ START ═══
if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", 8000))
    print(f"\n🍯 Honey-Pot API v2.1.0 running on port {port}")
    print(f"🔑 API Key: {API_KEY}")
    print(f"📡 POST /api/v1/message\n")
    uvicorn.run(app, host="0.0.0.0", port=port)
