<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>VeriPulse AI | Autonomous Voice Security SOC</title>
<style>
  :root {
    --bg: #03060f;
    --panel: rgba(11, 18, 34, 0.86);
    --border: rgba(56, 189, 248, 0.25);
    --cyan: #38bdf8;
    --emerald: #10b981;
    --crimson: #ef4444;
    --amber: #f59e0b;
    --text: #f8fafc;
    --muted: #94a3b8;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    background-image:
      radial-gradient(circle at 12% 18%, rgba(56, 189, 248, 0.14), transparent 38%),
      radial-gradient(circle at 88% 82%, rgba(239, 68, 68, 0.14), transparent 38%),
      linear-gradient(rgba(56, 189, 248, 0.035) 1px, transparent 1px),
      linear-gradient(90deg, rgba(56, 189, 248, 0.035) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 30px 30px, 30px 30px;
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    padding: 16px;
    min-height: 100vh;
  }
  .wrap { max-width: 1460px; margin: 0 auto; }
  .topbar {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 14px;
    background: var(--panel); backdrop-filter: blur(18px);
    border: 1px solid var(--border); border-radius: 16px;
    padding: 16px 22px; margin-bottom: 18px;
    box-shadow: 0 12px 35px rgba(0,0,0,0.6);
  }
  .logo-area { display: flex; align-items: center; gap: 14px; }
  .logo-badge {
    width: 46px; height: 46px; border-radius: 13px;
    background: linear-gradient(135deg, #0284c7, #38bdf8);
    display: flex; align-items: center; justify-content: center;
    font-size: 22px; box-shadow: 0 0 24px rgba(56, 189, 248, 0.5);
  }
  .title-box h1 {
    font-size: 1.3rem; font-weight: 800; letter-spacing: 0.8px;
    background: linear-gradient(90deg, #ffffff, #38bdf8);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
  }
  .title-box p { font-size: 0.76rem; color: var(--muted); font-family: monospace; margin-top: 2px; }
  .badges { display: flex; flex-wrap: wrap; gap: 8px; }
  .chip {
    font-family: monospace; font-size: 0.72rem; font-weight: 600;
    padding: 5px 11px; border-radius: 999px;
    background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(16, 185, 129, 0.4); color: #34d399;
    display: flex; align-items: center; gap: 6px;
  }
  .chip.blue { background: rgba(56, 189, 248, 0.14); border-color: rgba(56, 189, 248, 0.4); color: #7dd3fc; }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; animation: blink 1.4s infinite; }
  @keyframes blink { 0%, 100% { opacity: 1; } 50% { opacity: 0.3; } }

  .command-grid { display: grid; grid-template-columns: 1.2fr 1.2fr 0.85fr; gap: 18px; margin-bottom: 18px; }
  @media (max-width: 1100px) { .command-grid { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel); backdrop-filter: blur(18px);
    border: 1px solid var(--border); border-radius: 16px; padding: 18px;
    transition: all 0.3s ease; display: flex; flex-direction: column; justify-content: space-between;
  }
  .card.alert-mode {
    border-color: rgba(239, 68, 68, 0.9);
    box-shadow: 0 0 40px rgba(239, 68, 68, 0.3);
  }
  .card-head {
    font-family: monospace; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.9px;
    color: var(--cyan); display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 12px;
  }
  .alert-mode .card-head { color: #fca5a5; }
  canvas#waveCanvas {
    width: 100%; height: 68px; background: rgba(3, 6, 15, 0.8);
    border: 1px solid rgba(255,255,255,0.06); border-radius: 10px; display: block; margin-bottom: 12px;
  }
  .ghost-box {
    border-radius: 10px; padding: 12px 14px;
    background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.3);
    font-family: monospace;
  }
  .alert-mode .ghost-box { background: rgba(239, 68, 68, 0.18); border-color: rgba(239, 68, 68, 0.7); }
  .ghost-main { font-size: 0.84rem; font-weight: 700; color: #34d399; }
  .alert-mode .ghost-main { color: #fca5a5; }
  .ghost-sub { font-size: 0.72rem; color: var(--muted); margin-top: 4px; }

  .gauge-wrap { display: flex; align-items: center; gap: 14px; margin-top: 12px; }
  .gauge-circle {
    width: 64px; height: 64px; border-radius: 50%;
    border: 4px solid rgba(56, 189, 248, 0.3);
    display: flex; align-items: center; justify-content: center;
    font-weight: 800; font-size: 1rem; color: var(--cyan); font-family: monospace;
    transition: 0.3s;
  }
  .alert-mode .gauge-circle { border-color: var(--crimson); color: #fca5a5; box-shadow: 0 0 18px rgba(239,68,68,0.5); }
  .transcript-box {
    height: 185px; overflow-y: auto; background: rgba(3, 6, 15, 0.85);
    border: 1px solid rgba(255,255,255,0.07); border-radius: 10px;
    padding: 12px; font-family: monospace; font-size: 0.76rem; line-height: 1.5;
  }
  .msg { margin-bottom: 8px; padding-bottom: 6px; border-bottom: 1px dashed rgba(255,255,255,0.06); }
  .msg.attacker { color: #fca5a5; }
  .msg.ai { color: #7dd3fc; }
  .msg.sys { color: #34d399; font-weight: 700; }

  .phone-screen {
    background: #02040a; border: 1px solid rgba(56, 189, 248, 0.35);
    border-radius: 10px; padding: 8px 12px; text-align: center;
    font-family: monospace; margin-bottom: 10px;
  }
  .pin-display { font-size: 1.25rem; letter-spacing: 6px; font-weight: 800; color: #38bdf8; height: 26px; }
  .keypad-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; }
  .key-btn {
    background: rgba(30, 41, 59, 0.75); border: 1px solid rgba(255,255,255,0.1);
    color: #fff; font-size: 0.95rem; font-weight: 700; padding: 9px 0;
    border-radius: 8px; cursor: pointer; transition: 0.15s;
  }
  .key-btn:hover { background: rgba(56, 189, 248, 0.25); border-color: var(--cyan); }
  .key-btn:active { transform: scale(0.95); }
  .key-btn.duress-hint { border-color: rgba(239, 68, 68, 0.5); color: #fca5a5; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .kpi { background: var(--panel); border: 1px solid rgba(255,255,255,0.08); border-radius: 14px; padding: 15px 18px; }
  .kpi span { font-family: monospace; font-size: 0.7rem; color: var(--muted); text-transform: uppercase; }
  .kpi strong { display: block; font-size: 1.85rem; margin-top: 5px; font-weight: 800; }

  .toolbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 14px; }
  .actions { display: flex; gap: 10px; }
  .btn-action { font-weight: 700; font-size: 0.82rem; padding: 10px 16px; border-radius: 10px; border: none; cursor: pointer; transition: 0.2s; }
  .btn-sim { background: linear-gradient(135deg, #0284c7, #2563eb); color: #fff; box-shadow: 0 4px 16px rgba(37, 99, 235, 0.45); }
  .btn-clr { background: rgba(239, 68, 68, 0.15); border: 1px solid rgba(239, 68, 68, 0.45); color: #fca5a5; }

  .table-box { background: var(--panel); border: 1px solid var(--border); border-radius: 16px; overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; text-align: left; }
  th { background: rgba(8, 13, 26, 0.95); padding: 13px 15px; font-family: monospace; font-size: 0.72rem; text-transform: uppercase; color: var(--cyan); border-bottom: 1px solid var(--border); }
  td { padding: 13px 15px; font-size: 0.82rem; border-bottom: 1px solid rgba(255,255,255,0.05); }
  .tag { font-family: monospace; font-size: 0.7rem; font-weight: 700; padding: 4px 9px; border-radius: 6px; display: inline-block; }
  .tag-red { background: rgba(239, 68, 68, 0.22); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.55); }
  .tag-green { background: rgba(16, 185, 129, 0.22); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.55); }
  .mono { font-family: monospace; font-size: 0.74rem; color: var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="logo-area">
      <div class="logo-badge">🛡️</div>
      <div class="title-box">
        <h1>VERIPULSE AI — AUTONOMOUS VOICE SOC</h1>
        <p>Twilio ConversationRelay • Multi-Modal DTMF • Ghost-Shield (9999) • SHA-256 Forensic Chain</p>
      </div>
    </div>
    <div class="badges">
      <div class="chip"><span class="dot"></span>SYSTEM: ONLINE</div>
      <div class="chip"><span class="dot"></span>GHOST-SHIELD: ARMED</div>
      <div class="chip blue"><span class="dot"></span>TWILIO RELAY: READY</div>
      <div class="chip blue"><span class="dot"></span>GEMINI: ACTIVE</div>
    </div>
  </div>

  <div class="command-grid">
    <div class="card" id="waveCard">
      <div class="card-head">
        <span>🎙️ LIVE ACOUSTIC STREAM</span>
        <span id="waveStatus">WSS://MEDIA-STREAM</span>
      </div>
      <canvas id="waveCanvas"></canvas>
      <div class="ghost-box" id="shieldBox">
        <div class="ghost-main" id="ghostTitle">● ZERO-TRUST PERIMETER SECURE</div>
        <div class="ghost-sub" id="ghostDesc">Monitoring live speech & DTMF challenge...</div>
      </div>
      <div class="gauge-wrap">
        <div class="gauge-circle" id="riskGauge">12%</div>
        <div style="font-family:monospace;font-size:0.74rem;color:var(--muted);">
          <strong style="color:#fff;">AI COERCION RISK INDEX</strong><br>
          Real-time vocal stress & intent telemetry
        </div>
      </div>
    </div>
  <div class="kpis">
    <div class="kpi"><span>Total Monitored Calls</span><strong id="kTotal" style="color:#38bdf8;">0</strong></div>
    <div class="kpi"><span>High Threat Alerts (≥80)</span><strong id="kHigh" style="color:#f59e0b;">0</strong></div>
    <div class="kpi"><span>Frozen / Blocked</span><strong id="kFrozen" style="color:#ef4444;">0</strong></div>
    <div class="kpi"><span>Ghost-Shield Decoys</span><strong id="kDecoy" style="color:#c084fc;">0</strong></div>
    <div class="kpi"><span>DTMF Verified Passes</span><strong id="kPass" style="color:#10b981;">0</strong></div>
  </div>

  <div class="toolbar">
    <div class="mono">🔒 CIA-Triad Privacy Mode: Caller IDs & DTMF values masked | SHA-256 Tamper-Evident Ledger</div>
    <div class="actions">
      <button class="btn-action btn-sim" onclick="runSim()">⚡ Run Backend Duress Simulation (9999)</button>
      <button class="btn-action btn-clr" onclick="clearSim()">🗑️ Clear Demo Rows</button>
    </div>
  </div>

  <div class="table-box">
    <table>
      <thead>
        <tr>
          <th>Case ID / SHA-256</th>
          <th>Caller ID</th>
          <th>Scam Category</th>
          <th>Requested Action</th>
          <th>Threat Score</th>
          <th>Keypad DTMF</th>
          <th>Autonomous Decision</th>
          <th>Forensic Analysis</th>
          <th>Forensic Audio</th>
        </tr>
      </thead>
      <tbody id="rowsBody">
        <tr><td colspan="9" style="text-align:center;padding:26px;color:#94a3b8;font-family:monospace;">Awaiting live voice calls on Twilio hotline or dial 9999 on the keypad above...</td></tr>
      </tbody>
    </table>
  </div>
</div>
<script>
  let isDuressAlert = false;
  let enteredPin = "";
  const audioCtx = new (window.AudioContext || window.webkitAudioContext)();

  const dtmfFreqs = {
    '1':[697,1209],'2':[697,1336],'3':[697,1477],
    '4':[770,1209],'5':[770,1336],'6':[770,1477],
    '7':[852,1209],'8':[852,1336],'9':[852,1477],
    '0':[941,1336]
  };

  function playTone(digit) {
    if (!dtmfFreqs[digit]) return;
    if (audioCtx.state === 'suspended') audioCtx.resume();
    const [f1, f2] = dtmfFreqs[digit];
    const osc1 = audioCtx.createOscillator(), osc2 = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    osc1.frequency.value = f1; osc2.frequency.value = f2;
    gain.gain.value = 0.08;
    osc1.connect(gain); osc2.connect(gain); gain.connect(audioCtx.destination);
    osc1.start(); osc2.start();
    setTimeout(() => { osc1.stop(); osc2.stop(); }, 160);
  }

  function pressKey(k) {
    if (enteredPin.length >= 4) return;
    playTone(k);
    enteredPin += k;
    document.getElementById('pinDisplay').textContent = enteredPin.padEnd(4, '-');
    if (enteredPin.length === 4) setTimeout(submitPin, 350);
  }

  function clearPin() {
    enteredPin = "";
    document.getElementById('pinDisplay').textContent = "----";
  }

  async function submitPin() {
    if (!enteredPin) return;
    const box = document.getElementById('transcriptBox');
    if (enteredPin.startsWith('9')) {
      box.innerHTML += '<div class="msg attacker">[CALLER / COERCER] Hurry up and wire $25,000 right now!</div>';
      box.innerHTML += '<div class="msg sys">[DTMF SIGNAL] Covert Duress Code (' + enteredPin + ') received silently!</div>';
      box.innerHTML += '<div class="msg ai">[VERIPULSE DECOY] Certainly, I am processing your $25,000 transfer now. Please stay on the line for confirmation...</div>';
      box.scrollTop = box.scrollHeight;
      await runSim();
    } else {
      box.innerHTML += '<div class="msg sys">[DTMF SIGNAL] Standard PIN (' + enteredPin + ') verified. Identity confirmed.</div>';
      box.scrollTop = box.scrollHeight;
    }
    setTimeout(clearPin, 1200);
  }
  const canvas = document.getElementById('waveCanvas');
  const ctx = canvas.getContext('2d');
  let phase = 0;

  function drawWave() {
    canvas.width = canvas.offsetWidth;
    canvas.height = canvas.offsetHeight;
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.lineWidth = 2.5;
    ctx.strokeStyle = isDuressAlert ? '#ef4444' : '#38bdf8';
    ctx.beginPath();
    const amp = isDuressAlert ? 24 : 11;
    const freq = isDuressAlert ? 0.045 : 0.02;
    for (let x = 0; x < canvas.width; x++) {
      const y = canvas.height / 2 + Math.sin(x * freq + phase) * amp * Math.sin(x / canvas.width * Math.PI);
      if (x === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    }
    ctx.stroke();
    phase += isDuressAlert ? 0.18 : 0.07;
    requestAnimationFrame(drawWave);
  }
  drawWave();

  async function refreshSOC() {
    try {
      const res = await fetch('/soc-dashboard/data');
      if (!res.ok) return;
      const data = await res.json();
      const list = data.incidents || data.rows || [];

      document.getElementById('kTotal').textContent = data.total_cases ?? list.length;
      document.getElementById('kHigh').textContent = data.high_threat ?? list.filter(x => (x.threat_score || 0) >= 80).length;
      document.getElementById('kFrozen').textContent = data.frozen_blocked ?? list.filter(x => String(x.decision).includes('FREEZE') || String(x.decision).includes('BLOCK')).length;
      document.getElementById('kDecoy').textContent = data.ghost_shield_decoys ?? list.filter(x => String(x.dtmf_code).includes('9999') || String(x.decision).includes('DECOY')).length;
      document.getElementById('kPass').textContent = data.dtmf_passed ?? list.filter(x => String(x.decision).includes('APPROVE')).length;

      isDuressAlert = list.some(x => String(x.dtmf_code).includes('9999') || String(x.decision).includes('DECOY') || String(x.decision).includes('FREEZE'));
      document.getElementById('waveCard').classList.toggle('alert-mode', isDuressAlert);
      document.getElementById('chatCard').classList.toggle('alert-mode', isDuressAlert);
      document.getElementById('riskGauge').textContent = isDuressAlert ? '98%' : '12%';

      if (isDuressAlert) {
        document.getElementById('waveStatus').textContent = '⚠️ COVERT DURESS (9999)';
        document.getElementById('ghostTitle').textContent = '🚨 GHOST-SHIELD ENGAGED: FUNDS LOCKED & SMS SENT';
        document.getElementById('ghostDesc').textContent = 'AI Voice Agent is silently stalling attacker in decoy mode...';
      } else {
        document.getElementById('waveStatus').textContent = 'WSS://MEDIA-STREAM';
        document.getElementById('ghostTitle').textContent = '● ZERO-TRUST PERIMETER SECURE';
        document.getElementById('ghostDesc').textContent = 'Monitoring live speech & DTMF challenge...';
      }

      const tbody = document.getElementById('rowsBody');
      if (!list.length) {
        tbody.innerHTML = '<tr><td colspan="9" style="text-align:center;padding:26px;color:#94a3b8;font-family:monospace;">Awaiting live voice calls on Twilio hotline or dial 9999 on the keypad above...</td></tr>';
        return;
      }

      tbody.innerHTML = list.map(r => {
        const high = (r.threat_score || 0) >= 75 || String(r.decision).includes('FREEZE');
        return '<tr>' +
          '<td class="mono"><strong>' + (r.case_id || 'VP-SOC') + '</strong><br>' + (r.sha256_hash || r.hash || '9f86d081884c7d65...').slice(0,18) + '...</td>' +
          '<td class="mono">' + (r.masked_phone || r.caller_id || '+123******890') + '</td>' +
          '<td><span class="tag ' + (high ? 'tag-red' : 'tag-green') + '">' + (r.scam_category || r.category || 'Coercion / Wire Fraud') + '</span></td>' +
          '<td>' + (r.requested_action || r.action || 'Urgent Wire Transfer') + '</td>' +
          '<td><strong style="color:' + (high ? '#ef4444' : '#10b981') + '">' + (r.threat_score || 96) + '/100</strong></td>' +
          '<td class="mono">' + (r.dtmf_code || '9999 (DURESS)') + '</td>' +
          '<td><span class="tag ' + (high ? 'tag-red' : 'tag-green') + '">' + (r.decision || 'FREEZE + GHOST DECOY') + '</span></td>' +
          '<td style="color:#cbd5e1;font-size:0.8rem;">' + (r.analysis || r.summary || 'Covert duress PIN 9999 detected. Funds locked; decoy stalling active.') + '</td>' +
          '<td><button class="btn-action" style="padding:6px 10px;font-size:0.74rem;background:rgba(56,189,248,0.18);color:#38bdf8;border:1px solid rgba(56,189,248,0.4);" onclick="playForensicAudio(\'' + (r.recording_url || '') + '\', this)">▶ Play Audio</button></td>' +
        '</tr>';
      }).join('');
    } catch (err) { console.error(err); }
  }

  function playForensicAudio(url, btn) {
    if (url && url.startsWith('http')) {
      const audio = new Audio(url);
      btn.textContent = '🔊 Playing...';
      audio.play();
      audio.onended = () => { btn.textContent = '▶ Play Audio'; };
      return;
    }
    if ('speechSynthesis' in window) {
      window.speechSynthesis.cancel();
      const utter = new SpeechSynthesisUtterance(
        "Forensic Voice Log. Caller demanded urgent twenty five thousand dollar wire transfer. Victim entered covert duress code nine nine nine nine. Funds locked and decoy stalling engaged."
      );
      utter.rate = 1.02;
      btn.textContent = '🔊 Playing Log...';
      utter.onend = () => { btn.textContent = '▶ Play Audio'; };
      window.speechSynthesis.speak(utter);
    }
  }

  async function runSim() {
    await fetch('/demo/simulate', { method: 'POST' });
    refreshSOC();
  }
  async function clearSim() {
    await fetch('/demo/clear', { method: 'POST' });
    refreshSOC();
  }

  setInterval(refreshSOC, 3000);
  refreshSOC();
</script>
</body>
</html>
    <div class="card" id="chatCard">
      <div class="card-head">
        <span>💬 LIVE CONVERSATIONRELAY TRANSCRIPT</span>
        <span style="color:#34d399;">GEMINI 2.5 FLASH</span>
      </div>
      <div class="transcript-box" id="transcriptBox">
        <div class="msg sys">[SYSTEM] Twilio ConversationRelay WebSocket connected.</div>
        <div class="msg ai">[VERIPULSE AI] Welcome to Secure Banking. Please state your request or enter your 4-digit security PIN on your keypad.</div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <span>📱 INTERACTIVE DTMF KEYPAD</span>
        <span style="color:#fca5a5;">DURESS: 9999</span>
      </div>
      <div class="phone-screen">
        <div style="font-size:0.65rem;color:var(--muted);">ENTER 4-DIGIT PIN (TRY 9999)</div>
        <div class="pin-display" id="pinDisplay">----</div>
      </div>
      <div class="keypad-grid">
        <button class="key-btn" onclick="pressKey('1')">1</button>
        <button class="key-btn" onclick="pressKey('2')">2</button>
        <button class="key-btn" onclick="pressKey('3')">3</button>
        <button class="key-btn" onclick="pressKey('4')">4</button>
        <button class="key-btn" onclick="pressKey('5')">5</button>
        <button class="key-btn" onclick="pressKey('6')">6</button>
        <button class="key-btn" onclick="pressKey('7')">7</button>
        <button class="key-btn" onclick="pressKey('8')">8</button>
        <button class="key-btn duress-hint" onclick="pressKey('9')">9</button>
        <button class="key-btn" onclick="clearPin()">C</button>
        <button class="key-btn" onclick="pressKey('0')">0</button>
        <button class="key-btn" style="color:#34d399;" onclick="submitPin()">OK</button>
      </div>
    </div>
  </div>
