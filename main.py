<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>VeriPulse AI | Autonomous Voice Security SOC</title>
<style>
  :root {
    --bg: #040711;
    --panel: rgba(12, 19, 36, 0.85);
    --border: rgba(56, 189, 248, 0.28);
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
      radial-gradient(circle at 10% 15%, rgba(56, 189, 248, 0.14), transparent 35%),
      radial-gradient(circle at 90% 85%, rgba(239, 68, 68, 0.14), transparent 35%),
      linear-gradient(rgba(56, 189, 248, 0.04) 1px, transparent 1px),
      linear-gradient(90deg, rgba(56, 189, 248, 0.04) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 32px 32px, 32px 32px;
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    padding: 18px;
    min-height: 100vh;
  }
  .wrap { max-width: 1400px; margin: 0 auto; }
  .topbar {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 15px;
    background: var(--panel); backdrop-filter: blur(16px);
    border: 1px solid var(--border); border-radius: 16px;
    padding: 18px 24px; margin-bottom: 18px;
    box-shadow: 0 12px 35px rgba(0,0,0,0.6);
  }
  .logo-area { display: flex; align-items: center; gap: 14px; }
  .logo-badge {
    width: 48px; height: 48px; border-radius: 14px;
    background: linear-gradient(135deg, #0284c7, #38bdf8);
    display: flex; align-items: center; justify-content: center;
    font-size: 24px; box-shadow: 0 0 25px rgba(56, 189, 248, 0.5);
  }
  .title-box h1 {
    font-size: 1.35rem; font-weight: 800; letter-spacing: 0.8px;
    background: linear-gradient(90deg, #ffffff, #38bdf8);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
  }
  .title-box p { font-size: 0.78rem; color: var(--muted); font-family: monospace; margin-top: 3px; }
  .badges { display: flex; flex-wrap: wrap; gap: 8px; }
  .status-chip {
    font-family: monospace; font-size: 0.74rem; font-weight: 600;
    padding: 6px 12px; border-radius: 999px;
    background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(16, 185, 129, 0.4); color: #34d399;
    display: flex; align-items: center; gap: 6px;
  }
  .status-chip.blue { background: rgba(56, 189, 248, 0.14); border-color: rgba(56, 189, 248, 0.4); color: #7dd3fc; }
  .pulse-dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; animation: blink 1.4s infinite; }
  @keyframes blink { 0%, 100% { opacity: 1; } 50% { opacity: 0.3; } }
  .hud-grid { display: grid; grid-template-columns: 1.4fr 1fr; gap: 18px; margin-bottom: 18px; }
  @media (max-width: 900px) { .hud-grid { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel); backdrop-filter: blur(16px);
    border: 1px solid var(--border); border-radius: 16px; padding: 20px;
    transition: all 0.3s ease;
  }
  .card.alert-mode {
    border-color: rgba(239, 68, 68, 0.85);
    box-shadow: 0 0 40px rgba(239, 68, 68, 0.3);
  }
  .card-head {
    font-family: monospace; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 1px;
    color: var(--cyan); display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 14px;
  }
  .alert-mode .card-head { color: #fca5a5; }
  canvas#waveCanvas {
    width: 100%; height: 72px;
    background: rgba(4, 7, 17, 0.75);
    border: 1px solid rgba(255,255,255,0.06);
    border-radius: 12px; display: block;
  }
  .ghost-box {
    height: 72px; border-radius: 12px; padding: 12px 16px;
    background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.3);
    display: flex; flex-direction: column; justify-content: center; font-family: monospace;
  }
  .alert-mode .ghost-box {
    background: rgba(239, 68, 68, 0.18); border-color: rgba(239, 68, 68, 0.7);
  }
  .ghost-main { font-size: 0.88rem; font-weight: 700; color: #34d399; }
  .alert-mode .ghost-main { color: #fca5a5; }
  .ghost-sub { font-size: 0.74rem; color: var(--muted); margin-top: 4px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .kpi {
    background: var(--panel); border: 1px solid rgba(255,255,255,0.08);
    border-radius: 14px; padding: 16px 20px;
  }
  .kpi span { font-family: monospace; font-size: 0.72rem; color: var(--muted); text-transform: uppercase; }
  .kpi strong { display: block; font-size: 2rem; margin-top: 6px; font-weight: 800; }
  .toolbar {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 12px; margin-bottom: 14px;
  }
  .privacy-note { font-family: monospace; font-size: 0.76rem; color: var(--muted); }
  .actions { display: flex; gap: 10px; }
  button {
    font-weight: 700; font-size: 0.84rem; padding: 11px 18px; border-radius: 10px;
    border: none; cursor: pointer; transition: 0.2s;
  }
  .btn-sim {
    background: linear-gradient(135deg, #0284c7, #2563eb); color: #fff;
    box-shadow: 0 4px 18px rgba(37, 99, 235, 0.45);
  }
  .btn-sim:hover { transform: translateY(-1px); box-shadow: 0 6px 24px rgba(37, 99, 235, 0.65); }
  .btn-clr {
    background: rgba(239, 68, 68, 0.15); border: 1px solid rgba(239, 68, 68, 0.45); color: #fca5a5;
  }
  .btn-clr:hover { background: rgba(239, 68, 68, 0.28); }
  .table-box {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 16px; overflow-x: auto;
  }
  table { width: 100%; border-collapse: collapse; text-align: left; }
  th {
    background: rgba(8, 13, 26, 0.95); padding: 14px 16px;
    font-family: monospace; font-size: 0.74rem; text-transform: uppercase;
    color: var(--cyan); border-bottom: 1px solid var(--border);
  }
  td { padding: 14px 16px; font-size: 0.84rem; border-bottom: 1px solid rgba(255,255,255,0.05); }
  tr:hover td { background: rgba(56, 189, 248, 0.05); }
  .tag {
    font-family: monospace; font-size: 0.72rem; font-weight: 700;
    padding: 4px 10px; border-radius: 6px; display: inline-block;
  }
  .tag-red { background: rgba(239, 68, 68, 0.22); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.55); }
  .tag-green { background: rgba(16, 185, 129, 0.22); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.55); }
  .mono { font-family: monospace; font-size: 0.76rem; color: var(--muted); }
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
      <div class="status-chip"><span class="pulse-dot"></span>SYSTEM: ONLINE</div>
      <div class="status-chip"><span class="pulse-dot"></span>GHOST-SHIELD: ARMED</div>
      <div class="status-chip blue"><span class="pulse-dot"></span>TWILIO RELAY: READY</div>
      <div class="status-chip blue"><span class="pulse-dot"></span>GEMINI: ACTIVE</div>
    </div>
  </div>

  <div class="hud-grid">
    <div class="card" id="waveCard">
      <div class="card-head">
        <span>🎙️ LIVE CONVERSATIONRELAY ACOUSTIC TELEMETRY</span>
        <span id="waveStatus">WSS://MEDIA-STREAM ACTIVE</span>
      </div>
      <canvas id="waveCanvas"></canvas>
    </div>

    <div class="card" id="shieldCard">
      <div class="card-head">
        <span>👻 GHOST-SHIELD COVERT DURESS ENGINE</span>
        <span id="shieldMode">STANDBY</span>
      </div>
      <div class="ghost-box">
        <div class="ghost-main" id="ghostTitle">● ZERO-TRUST VOICE PERIMETER SECURE</div>
        <div class="ghost-sub" id="ghostDesc">Monitoring live speech intent & DTMF keypad challenge (Code 9999)...</div>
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
    <div class="privacy-note">🔒 CIA-Triad Privacy Mode: Caller IDs & DTMF values masked | SHA-256 Tamper-Evident Ledger</div>
    <div class="actions">
      <button class="btn-sim" onclick="runSim()">⚡ Run Live Duress Simulation (9999)</button>
      <button class="btn-clr" onclick="clearSim()">🗑️ Clear Demo Rows</button>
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
        </tr>
      </thead>
      <tbody id="rowsBody">
        <tr><td colspan="8" style="text-align:center;padding:28px;color:#94a3b8;font-family:monospace;">Awaiting live voice calls on Twilio hotline or click "Run Live Duress Simulation"...</td></tr>
      </tbody>
    </table>
  </div>
</div>
<script>
  let isDuressAlert = false;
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
    const amp = isDuressAlert ? 24 : 12;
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
      document.getElementById('shieldCard').classList.toggle('alert-mode', isDuressAlert);

      if (isDuressAlert) {
        document.getElementById('waveStatus').textContent = '⚠️ COVERT DURESS SIGNAL (9999)';
        document.getElementById('shieldMode').textContent = 'ACTIVE STALLING';
        document.getElementById('ghostTitle').textContent = '🚨 GHOST-SHIELD ENGAGED: FUNDS LOCKED & SMS ALERT SENT';
        document.getElementById('ghostDesc').textContent = 'AI Voice Agent is silently stalling attacker in decoy mode without tipping them off...';
      } else {
        document.getElementById('waveStatus').textContent = 'WSS://MEDIA-STREAM ACTIVE';
        document.getElementById('shieldMode').textContent = 'STANDBY';
        document.getElementById('ghostTitle').textContent = '● ZERO-TRUST VOICE PERIMETER SECURE';
        document.getElementById('ghostDesc').textContent = 'Monitoring live speech intent & DTMF keypad challenge (Code 9999)...';
      }

      const tbody = document.getElementById('rowsBody');
      if (!list.length) {
        tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;padding:28px;color:#94a3b8;font-family:monospace;">Awaiting live voice calls on Twilio hotline or click "Run Live Duress Simulation"...</td></tr>';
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
        '</tr>';
      }).join('');
    } catch (err) { console.error(err); }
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
