const state = {
  presets: [],
  activePresetId: null,
  extractedTokens: [],
  keyMode: 'jwks',
  lastResult: null,
};

const els = {
  dropzone: document.getElementById('dropzone'),
  fileInput: document.getElementById('fileInput'),
  uploadStatus: document.getElementById('uploadStatus'),
  extractedList: document.getElementById('extractedList'),
  tokenInput: document.getElementById('tokenInput'),
  jwksInput: document.getElementById('jwksInput'),
  pemInput: document.getElementById('pemInput'),
  hmacInput: document.getElementById('hmacInput'),
  expectedIss: document.getElementById('expectedIss'),
  expectedAud: document.getElementById('expectedAud'),
  clockSkew: document.getElementById('clockSkew'),
  runAuditBtn: document.getElementById('runAuditBtn'),
  presetList: document.getElementById('presetList'),
  verdictValue: document.getElementById('verdictValue'),
  scoreValue: document.getElementById('scoreValue'),
  sigValue: document.getElementById('sigValue'),
  bytesValue: document.getElementById('bytesValue'),
  sigBanner: document.getElementById('sigBanner'),
  sigSummaryTitle: document.getElementById('sigSummaryTitle'),
  sigSummaryText: document.getElementById('sigSummaryText'),
  sigMeta: document.getElementById('sigMeta'),
  findingsStream: document.getElementById('findingsStream'),
  headerJson: document.getElementById('headerJson'),
  payloadJson: document.getElementById('payloadJson'),
  snippetNode: document.getElementById('snippetNode'),
  snippetPhp: document.getElementById('snippetPhp'),
  snippetNginx: document.getElementById('snippetNginx'),
  markdownPreview: document.getElementById('markdownPreview'),
  copyMdBtn: document.getElementById('copyMdBtn'),
  downloadMdBtn: document.getElementById('downloadMdBtn'),
  downloadJsonBtn: document.getElementById('downloadJsonBtn'),
  motionToggle: document.getElementById('motionToggle'),
};

function setKeyMode(mode) {
  state.keyMode = mode;
  document.querySelectorAll('.seg-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.keyMode === mode);
  });
  document.getElementById('keyModeJwks').hidden = mode !== 'jwks';
  document.getElementById('keyModePem').hidden = mode !== 'pem';
  document.getElementById('keyModeHmac').hidden = mode !== 'hmac';
}

function setActiveTab(tab) {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.hidden = panel.id !== `panel-${tab}`;
  });
}

function formatVerdict(v) {
  if (v === 'PASS') return { label: 'PASS', cls: 'is-pass' };
  if (v === 'WARN') return { label: 'WARN', cls: 'is-warn' };
  if (v === 'FAIL_HIGH') return { label: 'FAIL (HIGH)', cls: 'is-fail' };
  return { label: 'FAIL (CRITICAL)', cls: 'is-fail' };
}

function escapeHtml(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function renderAudit(data) {
  state.lastResult = data;
  const v = formatVerdict(data.verdict);

  els.verdictValue.textContent = v.label;
  els.verdictValue.className = `verdict-value ${v.cls}`;
  els.scoreValue.textContent = `${data.score} / 100`;
  els.sigValue.textContent = data.signature.status;
  els.bytesValue.textContent = `${data.metrics.tokenBytes.toLocaleString()} B`;

  els.sigBanner.className = `sig-banner ${v.cls}`;
  els.sigSummaryTitle.textContent = `${data.signature.algorithm} signature: ${data.signature.status}`;
  els.sigSummaryText.textContent = data.signature.message;
  const kidPart = data.signature.kid ? `kid=${data.signature.kid}` : 'kid=none';
  els.sigMeta.textContent = `${kidPart} · ${data.metrics.claimCount} claims · ${data.metrics.jwksKeyCount} JWKS keys`;

  if (!data.findings || data.findings.length === 0) {
    els.findingsStream.innerHTML = `
      <div class="empty-pass">
        <h3>All cryptographic and RFC 8725 policy checks passed</h3>
        <p>Signature verified cleanly with no expired claims, algorithm confusion, header injection, or sensitive payload leaks.</p>
      </div>
    `;
  } else {
    els.findingsStream.innerHTML = data.findings.map((f) => `
      <article class="finding-row sev-${escapeHtml(f.severity)}">
        <div class="finding-head">
          <h3 class="finding-title">${escapeHtml(f.title)}</h3>
          <span class="finding-sev">${escapeHtml(f.severity)} · ${escapeHtml(f.id)}</span>
        </div>
        <div class="finding-grid">
          <div>
            <span class="finding-col-label">Observation</span>
            <p class="finding-text">${escapeHtml(f.detail)}</p>
          </div>
          <div>
            <span class="finding-col-label">Remediation</span>
            <p class="finding-text">${escapeHtml(f.remediation)}</p>
          </div>
        </div>
      </article>
    `).join('');
  }

  els.headerJson.textContent = JSON.stringify(data.header, null, 2);
  els.payloadJson.textContent = JSON.stringify(data.payload, null, 2);
  els.snippetNode.textContent = data.snippets.node;
  els.snippetPhp.textContent = data.snippets.php;
  els.snippetNginx.textContent = data.snippets.nginx;
  els.markdownPreview.textContent = data.markdownReport;
}

async function runAudit() {
  els.runAuditBtn.disabled = true;
  els.runAuditBtn.textContent = 'Auditing...';
  try {
    const res = await fetch('/api/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        token: els.tokenInput.value,
        jwks: els.jwksInput.value,
        pem: els.pemInput.value,
        hmacSecret: els.hmacInput.value,
        expectedIss: els.expectedIss.value,
        expectedAud: els.expectedAud.value,
        clockSkewSec: Number(els.clockSkew.value || 60),
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      els.sigBanner.className = 'sig-banner is-fail';
      els.sigSummaryTitle.textContent = 'Input error';
      els.sigSummaryText.textContent = data.error || 'Audit request failed.';
      return;
    }
    renderAudit(data);
  } finally {
    els.runAuditBtn.disabled = false;
    els.runAuditBtn.textContent = 'Run security audit';
  }
}

async function handleFiles(fileList) {
  if (!fileList || fileList.length === 0) return;
  const fd = new FormData();
  Array.from(fileList).forEach((f, idx) => fd.append(`file_${idx}`, f, f.name));
  els.uploadStatus.textContent = `Parsing ${fileList.length} file(s) in memory...`;

  const res = await fetch('/api/extract', { method: 'POST', body: fd });
  const data = await res.json();
  if (!res.ok) {
    els.uploadStatus.textContent = data.error || 'Failed to parse uploaded file.';
    return;
  }

  const summaries = (data.files || []).map((f) => `${f.filename} (${f.detectedFormat})`);
  els.uploadStatus.textContent = `Loaded ${summaries.join(', ')}`;

  if (data.jwks) {
    els.jwksInput.value = data.jwks;
    setKeyMode('jwks');
  }
  if (data.pem) {
    els.pemInput.value = data.pem;
    if (!data.jwks) setKeyMode('pem');
  }
  if (data.tokens && data.tokens.length > 0) {
    state.extractedTokens = data.tokens;
    els.tokenInput.value = data.tokens[0];
    if (data.tokens.length > 1) {
      els.extractedList.hidden = false;
      els.extractedList.innerHTML = data.tokens.map((t, i) => `
        <button type="button" class="extracted-item ${i === 0 ? 'active' : ''}" data-token-idx="${i}">
          Token #${i + 1}: ${escapeHtml(t.slice(0, 34))}...
        </button>
      `).join('');
      els.extractedList.querySelectorAll('.extracted-item').forEach((btn) => {
        btn.addEventListener('click', () => {
          const idx = Number(btn.dataset.tokenIdx);
          els.tokenInput.value = state.extractedTokens[idx];
          els.extractedList.querySelectorAll('.extracted-item').forEach((b) => b.classList.remove('active'));
          btn.classList.add('active');
          runAudit();
        });
      });
    } else {
      els.extractedList.hidden = true;
    }
  }

  if (els.tokenInput.value.trim()) {
    await runAudit();
  }
}

function loadPreset(preset) {
  state.activePresetId = preset.id;
  els.tokenInput.value = preset.token;
  els.jwksInput.value = preset.jwks;
  els.pemInput.value = preset.pem;
  els.hmacInput.value = preset.hmacSecret;
  els.expectedIss.value = preset.expectedIss;
  els.expectedAud.value = preset.expectedAud;
  els.clockSkew.value = String(preset.clockSkewSec);
  setKeyMode('jwks');
  els.extractedList.hidden = true;
  els.uploadStatus.textContent = '';

  document.querySelectorAll('.preset-item').forEach((el) => {
    el.classList.toggle('active', el.dataset.presetId === preset.id);
  });
  runAudit();
}

function downloadBlob(content, filename, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

async function init() {
  document.querySelectorAll('.seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => setKeyMode(btn.dataset.keyMode));
  });
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => setActiveTab(btn.dataset.tab));
  });

  els.runAuditBtn.addEventListener('click', runAudit);

  els.dropzone.addEventListener('click', () => els.fileInput.click());
  els.dropzone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      els.fileInput.click();
    }
  });
  els.fileInput.addEventListener('change', (e) => handleFiles(e.target.files));
  els.dropzone.addEventListener('dragover', (e) => {
    e.preventDefault();
    els.dropzone.classList.add('is-dragover');
  });
  els.dropzone.addEventListener('dragleave', () => els.dropzone.classList.remove('is-dragover'));
  els.dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    els.dropzone.classList.remove('is-dragover');
    handleFiles(e.dataTransfer.files);
  });

  els.copyMdBtn.addEventListener('click', async () => {
    if (!state.lastResult) return;
    await navigator.clipboard.writeText(state.lastResult.markdownReport);
    els.copyMdBtn.textContent = 'Copied';
    setTimeout(() => { els.copyMdBtn.textContent = 'Copy MD'; }, 1400);
  });
  els.downloadMdBtn.addEventListener('click', () => {
    if (!state.lastResult) return;
    downloadBlob(state.lastResult.markdownReport, 'jwt-audit-brief.md', 'text/markdown;charset=utf-8');
  });
  els.downloadJsonBtn.addEventListener('click', () => {
    if (!state.lastResult) return;
    downloadBlob(JSON.stringify(state.lastResult, null, 2), 'jwt-audit-telemetry.json', 'application/json;charset=utf-8');
  });

  document.querySelectorAll('[data-copy-snippet]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!state.lastResult) return;
      const key = btn.dataset.copySnippet;
      await navigator.clipboard.writeText(state.lastResult.snippets[key] || '');
      btn.textContent = 'Copied';
      setTimeout(() => { btn.textContent = 'Copy'; }, 1400);
    });
  });

  els.motionToggle.addEventListener('click', () => {
    const reduced = document.body.classList.toggle('reduced-motion');
    els.motionToggle.textContent = reduced ? 'Motion: Reduced' : 'Motion: On';
    els.motionToggle.setAttribute('aria-pressed', String(!reduced));
  });

  const res = await fetch('/api/presets');
  const data = await res.json();
  state.presets = data.presets || [];
  els.presetList.innerHTML = state.presets.map((p) => `
    <button type="button" class="preset-item" data-preset-id="${escapeHtml(p.id)}">
      <span class="preset-name">${escapeHtml(p.name)}</span>
      <span class="preset-desc">${escapeHtml(p.summary)}</span>
    </button>
  `).join('');
  els.presetList.querySelectorAll('.preset-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      const found = state.presets.find((p) => p.id === btn.dataset.presetId);
      if (found) loadPreset(found);
    });
  });

  if (state.presets.length > 0) {
    loadPreset(state.presets[1] || state.presets[0]);
  }
}

init();
