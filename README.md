# VeriPulse AI — Autonomous Real-Time Voice Anti-Fraud, Coercion Detection & Ghost-Shield SOC

Built for the **Twilio Voice AI Hackathon (Track 1: The Voice AI Agent)**.

VeriPulse AI turns live phone calls into an autonomous Security Operations Center (SOC). Using Twilio ConversationRelay, Gemini 2.5 Flash, Multi-Modal DTMF, SQLite, and SHA-256 forensic chain-of-custody, it detects fraud, social engineering, and coercion in real time and protects victims silently.

## Ghost-Shield Covert Decoy Protocol
Traditional anti-fraud systems hang up or announce a block—which can endanger a coerced victim or tip off an attacker.
- **Silent Duress PIN (`9999` / any `9xxx`)**: Victim enters a covert duress code on the keypad.
- **Fake Compliance & Attacker Stalling**: AI calmly pretends the transfer is approved/processing and asks bureaucratic verification questions to stall the attacker (live stalling timer on SOC).
- **Covert Freeze Backchannel**: Transaction is frozen silently, SHA-256 forensic hash is generated, and discreet SOS SMS is dispatched.
- **US Scam Archetype Classification**: Grandparent/Hostage Coercion, Bank/Authority Impersonation, IRS/Government Threat, Gift Card/Tech Support Scam, Legitimate Transaction.
- **Deterministic Server Guardrail**: `APPROVE` is impossible without valid PIN and risk < 60, even under prompt injection.

## Security & Compliance
- `X-Twilio-Signature` cryptographic webhook validation
- PIN removed from logs; DTMF & caller IDs masked in dashboard
- WebSocket limits (connections, message size, max turns)
- AI + recording disclosure at call start (US FCC/TCPA alignment)
- XSS escaping and prompt-injection isolation

## Live Endpoints
- **Live SOC Command Center:** https://veripulse-voice-ai-3.onrender.com/soc-dashboard
- **Twilio Voice Webhook:** https://veripulse-voice-ai-3.onrender.com/incoming-call (HTTP POST)
- **Health Check:** https://veripulse-voice-ai-3.onrender.com/health
- **Demo Simulation:** POST https://veripulse-voice-ai-3.onrender.com/demo/simulate

## Environment Variables
`TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_PHONE_NUMBER`, `GEMINI_API_KEY`, `PUBLIC_URL`, optional `SECURITY_OFFICER_PHONE`

## License
MIT License
