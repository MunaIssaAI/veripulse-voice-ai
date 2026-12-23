# 🛡️ VeriPulse AI — Autonomous Voice Anti-Fraud & Ghost-Shield SOC

> **Built for the Twilio Voice AI Hackathon (Track 1: The Voice AI Agent)**  
> *Zero-Trust Real-Time Voice Security Operations Center (SOC) powered by Twilio ConversationRelay, Multi-Modal DTMF Verification, and Covert Duress Decoy Stalling.*

---

## 🚀 Overview

**VeriPulse AI** transforms live banking and enterprise phone calls into an autonomous, real-time **Voice Security Operations Center (SOC)**. Traditional voice authentication either blindly approves transactions when a victim is forced to speak under duress, or abruptly drops the call—alerting the scammer and endangering the victim.

**VeriPulse AI** bridges this gap by combining low-latency **Twilio ConversationRelay** voice intelligence with deterministic **DTMF keypad verification** and a covert **Ghost-Shield Duress Protocol (`9999`)**.

---

## ✨ Key Features & Capabilities

* **🎙️ Real-Time Social Engineering & Coercion Detection:** Continuously analyzes live call intent via WebSockets (`wss://`) to detect urgency, psychological manipulation, and high-risk transfer requests.
* **🔢 Multi-Modal DTMF Keypad Verification:** Prompts callers to enter a 4-digit security PIN silently via their phone keypad—eliminating acoustic eavesdropping and shoulder-surfing in public spaces.
* **👻 Ghost-Shield Covert Duress Protocol (`9999`):** If a victim is under physical or psychological coercion and enters a covert duress PIN (e.g., `9999` or any PIN starting with `9`), **Ghost-Shield Mode** activates silently:
  * **Instant Backend Freeze:** Funds are immediately locked and a priority alert is dispatched to the Security Officer via Twilio SMS.
  * **Silent Decoy Stalling:** The AI seamlessly convinces the attacker that the transfer is processing normally, keeping them stalled on the line without ever tipping them off.
  * **Deterministic Anti-Leak Guardrail (`safe_decoy_fallback`):** A Python transport-layer filter intercepts AI responses before TTS synthesis to guarantee words like *"frozen"* or *"blocked"* are never spoken during a duress event.
* **🧾 Tamper-Evident Forensic SOC Dashboard:** Live web command center displaying real-time call telemetry, masked caller identities, transcripts, **SHA-256** cryptographic audit hashes, and a one-click **Demo Simulation** mode.

---

## 🏗️ System Architecture

```text
[ Caller / Victim ] 
       │  (Voice + DTMF Keypad Tones)
       ▼
[ Twilio Voice & ConversationRelay ] ──(HTTP POST)──► /incoming-call (TwiML + X-Twilio-Signature)
       │
       │  (Bidirectional WebSocket: wss://)
       ▼
[ FastAPI Security Engine ] ◄──► [ Google Gemini (Function Calling) ]
       │                                    │
       ├──► Normal PIN ──► Authorize Transaction
       │
       └──► Duress PIN (9999) ──► Activate Ghost-Shield Mode
                                    ├──► Freeze Account in SQLite + SHA-256 Hash
                                    ├──► Dispatch Twilio SMS to Security Officer
                                    └──► AI Decoy Stalls Attacker Silently
```

---

## 🔐 Protecting the CIA Triad (Enterprise Security Design)

| Security Pillar | Implementation in VeriPulse AI |
| :--- | :--- |
| **Confidentiality** | • Silent DTMF keypad entry prevents spoken PIN interception.<br>• Cryptographic session PINs are purged from memory immediately after call termination.<br>• Caller phone numbers are masked (`+123******890`) on the live SOC dashboard. |
| **Integrity** | • Strict `X-Twilio-Signature` validation rejects spoofed webhooks (`HTTP 403`).<br>• Every security incident is sealed with a **SHA-256** forensic audit hash.<br>• Parameterized SQLite queries, input sanitization, and HTML escaping prevent SQLi & XSS. |
| **Availability** | • Non-blocking asynchronous **FastAPI** + **WebSockets** architecture.<br>• Integrated `SlowAPI` rate limiting protects endpoints against DDoS flooding. |
---

## 🌐 Live Endpoints

* **Live SOC Command Center:** `https://veripulse-voice-ai-3. https://onrender.com`
* **Twilio Voice Webhook (`HTTP POST`):** `https://veripulse-voice-ai-3. https://onrender.com`
* **System Health Check:** `https://veripulse-voice-ai-3. https://onrender.com`

---

## ⚙️ Quick Setup & Deployment

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure Environment Variables
Create a `.env` file in the root directory:
```env
TWILIO_ACCOUNT_SID=your_twilio_account_sid
TWILIO_AUTH_TOKEN=your_twilio_auth_token
TWILIO_PHONE_NUMBER=+1234567890
SECURITY_OFFICER_PHONE=+1987654321
GEMINI_API_KEY=your_google_gemini_api_key
PUBLIC_URL=https://veripulse-voice-ai-3. onrender.com
```

### 3. Run the FastAPI Server
```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

### 4. Connect Twilio Webhook
In your **Twilio Console**, configure your phone number's **"A call comes in"** webhook (`HTTP POST`) to:
```text
https://veripulse-voice-ai-3. https://onrender.com
```

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
## 🌐 Live Endpoints

* **Live SOC Command Center:** `https://veripulse-voice-ai-3[dot]onrender[dot]com/soc-dashboard`
* **Twilio Voice Webhook (`HTTP POST`):** `https://veripulse-voice-ai-3[dot]onrender[dot]com/incoming-call`
* **System Health Check:** `https://veripulse-voice-ai-3[dot]onrender[dot]com/health`

---

## ⚙️ Quick Setup & Deployment

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure Environment Variables
Create a `.env` file in the root directory:
```env
TWILIO_ACCOUNT_SID=your_twilio_account_sid
TWILIO_AUTH_TOKEN=your_twilio_auth_token
TWILIO_PHONE_NUMBER=+1234567890
SECURITY_OFFICER_PHONE=+1987654321
GEMINI_API_KEY=your_google_gemini_api_key
PUBLIC_URL=https://veripulse-voice-ai-3[dot]onrender[dot]com
```

### 3. Run the FastAPI Server
```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

### 4. Connect Twilio Webhook
In your **Twilio Console**, configure your phone number's **"A call comes in"** webhook (`HTTP POST`) to:
```text
https://veripulse-voice-ai-3[dot]onrender[dot]com/incoming-call
```

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
