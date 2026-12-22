# VeriPulse AI — Autonomous Real-Time Voice Anti-Fraud & DTMF Guard

Built for the Twilio Voice AI Hackathon (Track 1: The Voice AI Agent)

VeriPulse AI transforms live banking and enterprise phone calls into a trusted, autonomous Security Operations Center (SOC). Instead of blindly following voice commands or forcing callers to speak sensitive PINs aloud, it evaluates caller intent and social engineering risk in real time, verifies identity silently through phone keypad (DTMF) challenges, freezes fraudulent requests mid-call, dispatches cryptographic SMS receipts, and updates a live command dashboard.

## Why VeriPulse AI? Real-World Value & Beneficiaries
- For Everyday Users & Customers: Protects personal savings against phone coercion and social engineering, while eliminating shoulder-surfing risks in public places by allowing silent keypad PIN entry instead of speaking codes aloud.
- For Banks, Fintechs & Enterprises: Prevents high-value fraud losses before execution, automates thousands of simultaneous security checks at a fraction of call-center costs, and provides instant forensic audit trails.
- Reliable & Effective 24/7: Engineered on a lightweight, event-driven FastAPI & WebSocket architecture that delivers sub-second voice responses, instant call interruption handling, and continuous around-the-clock availability without slowing down user devices.

## Safe on Devices & Zero-Trust Client Design
- Zero Device Footprint: Callers need zero downloads, zero plugins, and zero elevated permissions—it works natively on any standard mobile phone or landline via standard voice and DTMF keypad tones.
- Safe Web Command Center: The /soc-dashboard runs purely in standard web browsers using clean, sanitized HTML/JavaScript with zero invasive scripts, local file access, or tracking cookies.

## Protecting the CIA Triad (Confidentiality, Integrity, Availability)
VeriPulse AI is architected around the core pillars of cybersecurity to guarantee enterprise trust:

1. Confidentiality (Protecting Secrets & Privacy):
   - Silent DTMF Keypad Verification prevents acoustic eavesdropping in public spaces.
   - Cryptographic session PINs are generated via Python's secrets module and purged from memory immediately after the call ends.
   - All API tokens are isolated in encrypted environment variables, and caller phone numbers are masked (e.g., +123****890) on the live dashboard.

2. Integrity (Preventing Tampering & Spoofing):
   - Strict X-Twilio-Signature cryptographic validation blocks spoofed webhooks with HTTP 403 Forbidden.
   - Prompt Injection & Jailbreak isolation prevents attackers from tricking the AI into bypassing PIN checks.
   - Input sanitization, HTML escaping (html.escape), and parameterized SQLite queries eliminate XSS and SQL Injection vulnerabilities.

3. Availability (Resilient & Responsive at All Times):
   - Non-blocking asynchronous FastAPI and Twilio ConversationRelay WebSockets ensure smooth, uninterrupted conversations 24/7.
   - Integrated SlowAPI rate limiting defends endpoints against DDoS flooding and resource exhaustion.

## Live Endpoints
- Live SOC Command Center: https://veripulse-voice-ai-3.onrender.com/soc-dashboard
- Twilio Voice Webhook: https://veripulse-voice-ai-3.onrender.com/incoming-call (HTTP POST)
- Health Check: https://veripulse-voice-ai-3.onrender.com/health

## Setup & Deployment
1. Clone the repository and install dependencies:
   pip install -r requirements.txt
2. Configure environment variables:
   TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_PHONE_NUMBER, GEMINI_API_KEY, PUBLIC_URL
3. Start the FastAPI server:
   uvicorn main:app --host 0.0.0.0 --port 8000
4. Point your Twilio Phone Number's "A call comes in" webhook to https://veripulse-voice-ai-3.onrender.com/incoming-call (HTTP POST).

## License
Licensed under the MIT License (LICENSE).
