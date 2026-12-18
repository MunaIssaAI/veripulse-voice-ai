# VeriPulse AI — Autonomous Real-Time Voice Anti-Fraud & DTMF Guard

Built for the Twilio Voice AI Hackathon (Track 1: The Voice AI Agent)

VeriPulse AI transforms live banking phone calls into an autonomous Security Operations Center (SOC). Instead of blindly following voice commands, it evaluates caller intent and social engineering risk in real time, verifies identity silently through phone keypad (DTMF) challenges to prevent surrounding eavesdropping, freezes fraudulent requests mid-call, dispatches cryptographic SMS receipts, and updates a live web command dashboard.

## Live Architecture & Key Innovations
1. Real-Time Threat & Coercion Scoring (0-100): Uses Twilio ConversationRelay (WebSockets) and Google Gemini 2.5 Flash to analyze urgency, duress, and social engineering indicators during live speech.
2. Silent Multi-Modal DTMF Keypad Challenge: Generates a cryptographic 4-digit session PIN and captures keypad digits (dtmf WebSocket events) silently so attackers nearby cannot overhear spoken codes.
3. Autonomous Account Freeze & SMS Receipts: Uses Gemini Function Calling (execute_security_action) to log forensic decisions in SQLite, freeze suspicious actions mid-call, send instant SMS alerts via Twilio Programmable Messaging, and stream updates to /soc-dashboard.
4. Enterprise-Grade Security: Enforces X-Twilio-Signature cryptographic validation, rate limiting (SlowAPI), input sanitization, XSS escaping, and prompt-injection isolation.

## Live Endpoints
- Live SOC Command Center: https://veripulse-voice-ai.onrender.com/soc-dashboard
- Twilio Voice Webhook: https://veripulse-voice-ai.onrender.com/incoming-call (HTTP POST)
- Health Check: https://veripulse-voice-ai.onrender.com/health

## Setup & Deployment
1. Clone the repository and install dependencies:
   pip install -r requirements.txt
2. Configure environment variables:
   TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_PHONE_NUMBER, GEMINI_API_KEY, PUBLIC_URL
3. Start the FastAPI server:
   uvicorn main:app --host 0.0.0.0 --port 8000
4. Point your Twilio Phone Number's "A call comes in" webhook to https://veripulse-voice-ai.onrender.com/incoming-call (HTTP POST).

## License
Licensed under the MIT License (LICENSE).
