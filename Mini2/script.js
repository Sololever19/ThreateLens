// ThreatLens — Main Application Controller (Auth, Validation, OSINT Collection, Alerts & Dashboard)

const views = {
  signin: document.getElementById('view-signin'),
  register: document.getElementById('view-register'),
  intake: document.getElementById('view-intake'),
  dashboard: document.getElementById('view-dashboard'),
  sources: document.getElementById('view-sources'),
};

const flowSteps = Array.from(document.querySelectorAll('.flow-step'));
const sideNav = document.getElementById('side-nav');
const sideNavBtns = Array.from(document.querySelectorAll('.side-nav-btn'));
const sessionBox = document.getElementById('sessionStatus');
const sessionText = document.getElementById('sessionText');
const sidebarSignout = document.getElementById('sidebar-signout');
const alertCountBadge = document.getElementById('alert-count-badge');
const postureBadge = document.getElementById('posture-badge');
const hudClock = document.getElementById('hud-clock');

let currentUser = null;
let activeDashRef = null;

// ---------- live UTC telemetry clock ----------

function tickClock() {
  if (!hudClock) return;
  const now = new Date();
  const hh = String(now.getUTCHours()).padStart(2, '0');
  const mm = String(now.getUTCMinutes()).padStart(2, '0');
  const ss = String(now.getUTCSeconds()).padStart(2, '0');
  hudClock.textContent = `${hh}:${mm}:${ss}Z`;
}
tickClock();
setInterval(tickClock, 1000);

// ---------- helpers ----------

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function fieldError(id, message) {
  const target = document.getElementById(id);
  if (target) target.textContent = message || '';
}

function clearErrors(ids) {
  ids.forEach((id) => fieldError(id, ''));
}

function showView(name, flowStage) {
  Object.entries(views).forEach(([key, node]) => {
    node.hidden = key !== name;
  });

  const isAuth = name === 'signin' || name === 'register';
  sideNav.hidden = isAuth;
  sidebarSignout.hidden = isAuth;

  if (!isAuth) {
    sideNavBtns.forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.nav === name);
    });
  }

  const stage = flowStage || (isAuth ? 1 : name === 'dashboard' ? 4 : 2);
  updateFlow(stage);
}

function updateFlow(activeStep) {
  flowSteps.forEach((node) => {
    const step = Number(node.dataset.step);
    node.classList.toggle('is-active', step === activeStep);
    node.classList.toggle('is-done', step < activeStep);
  });
}

function setSessionUI(user) {
  currentUser = user || null;
  if (user) {
    sessionBox.classList.add('is-live');
    sessionText.textContent = `OP // ${user.name.toUpperCase()}`;
    updateAlertBadge(user.email);
  } else {
    sessionBox.classList.remove('is-live');
    sessionText.textContent = 'LOCKED';
    alertCountBadge.hidden = true;
    postureBadge.textContent = 'STANDBY';
    postureBadge.className = 'tele-val mono';
  }
}

function updateAlertBadge(email) {
  const list = TLStorage.getHistory(email);
  const highCount = list.filter((r) => r.analysis && r.analysis.verdict === 'high').length;
  const cautionCount = list.filter((r) => r.analysis && r.analysis.verdict === 'caution').length;
  alertCountBadge.textContent = String(highCount);
  alertCountBadge.hidden = highCount === 0;

  if (highCount > 0) {
    postureBadge.textContent = `CRITICAL (${highCount})`;
    postureBadge.className = 'tele-val mono is-high';
  } else if (cautionCount > 0) {
    postureBadge.textContent = `ELEVATED (${cautionCount})`;
    postureBadge.className = 'tele-val mono is-warn';
  } else if (list.length > 0) {
    postureBadge.textContent = 'NOMINAL';
    postureBadge.className = 'tele-val mono is-ok';
  } else {
    postureBadge.textContent = 'READY';
    postureBadge.className = 'tele-val mono is-ok';
  }
}

// ---------- password visibility toggles ----------

document.querySelectorAll('.toggle-pw').forEach((btn) => {
  btn.addEventListener('click', () => {
    const input = document.getElementById(btn.dataset.target);
    if (!input) return;
    const isHidden = input.type === 'password';
    input.type = isHidden ? 'text' : 'password';
    btn.textContent = isHidden ? 'HIDE' : 'SHOW';
    btn.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
  });
});

// ---------- authentication ----------

document.getElementById('go-register').addEventListener('click', (e) => {
  e.preventDefault();
  showView('register', 1);
});

document.getElementById('go-signin').addEventListener('click', (e) => {
  e.preventDefault();
  showView('signin', 1);
});

document.getElementById('form-register').addEventListener('submit', async (e) => {
  e.preventDefault();
  clearErrors(['err-register-name', 'err-register-email', 'err-register-password', 'err-register-confirm']);
  const msg = document.getElementById('register-msg');
  msg.textContent = '';
  msg.className = 'form-msg';

  const name = document.getElementById('register-name').value.trim();
  const email = document.getElementById('register-email').value.trim().toLowerCase();
  const password = document.getElementById('register-password').value;
  const confirm = document.getElementById('register-confirm').value;

  let valid = true;
  if (!name) { fieldError('err-register-name', 'Enter your full name.'); valid = false; }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    fieldError('err-register-email', 'Enter a valid email address.'); valid = false;
  }
  if (password.length < 8) {
    fieldError('err-register-password', 'Use at least 8 characters.'); valid = false;
  }
  if (confirm !== password) {
    fieldError('err-register-confirm', "Passwords don't match."); valid = false;
  }
  if (!valid) return;

  const res = await TLStorage.registerUser({ name, email, password });
  if (!res.ok) {
    fieldError('err-register-email', res.error);
    return;
  }

  TLStorage.setSession(email);
  msg.textContent = 'Account provisioned.';
  msg.className = 'form-msg ok';
  enterIntake(res.user);
});

document.getElementById('form-signin').addEventListener('submit', async (e) => {
  e.preventDefault();
  clearErrors(['err-signin-email', 'err-signin-password']);
  const msg = document.getElementById('signin-msg');
  msg.textContent = '';
  msg.className = 'form-msg';

  const email = document.getElementById('signin-email').value.trim().toLowerCase();
  const password = document.getElementById('signin-password').value;

  const res = await TLStorage.authenticateUser(email, password);
  if (!res.ok) {
    msg.textContent = 'Email or passphrase is incorrect.';
    msg.className = 'form-msg error';
    return;
  }

  TLStorage.setSession(email);
  enterIntake(res.user);
});

document.getElementById('demo-signin').addEventListener('click', async () => {
  const demoEmail = 'analyst@threatlens.local';
  const demoPass = 'ThreatLens2026!';
  const users = TLStorage.getUsers();
  let user = users[demoEmail];
  if (!user) {
    const reg = await TLStorage.registerUser({
      name: 'Demo Analyst',
      email: demoEmail,
      password: demoPass,
    });
    user = reg.user;
  }
  TLStorage.setSession(demoEmail);
  enterIntake(user);
});

function doSignOut() {
  TLStorage.clearSession();
  setSessionUI(null);
  document.getElementById('form-signin').reset();
  document.getElementById('form-register').reset();
  document.getElementById('receipt').hidden = true;
  document.getElementById('intake-report-mount').innerHTML = '';
  document.getElementById('dash-report-mount').innerHTML = '';
  updateFileDropLabel(null);
  activeDashRef = null;
  showView('signin', 1);
}

document.getElementById('signout').addEventListener('click', doSignOut);
sidebarSignout.addEventListener('click', doSignOut);

function enterIntake(user) {
  setSessionUI(user);
  document.getElementById('welcome-line').textContent =
    `Operator ${user.name} cleared. Submit a target vector to interrogate open-source databases.`;
  renderRecentHistory(user.email);
  loadSettingsIntoUI();
  showView('intake', 2);
}

// ---------- navigation ----------

sideNavBtns.forEach((btn) => {
  btn.addEventListener('click', () => {
    if (!currentUser) return;
    const target = btn.dataset.nav;
    if (target === 'dashboard') {
      renderDashboard();
      showView('dashboard', 4);
    } else if (target === 'sources') {
      loadSettingsIntoUI();
      showView('sources', 4);
    } else {
      renderRecentHistory(currentUser.email);
      showView('intake', 2);
    }
  });
});

document.getElementById('go-dashboard-link').addEventListener('click', () => {
  if (!currentUser) return;
  renderDashboard();
  showView('dashboard', 4);
});

document.getElementById('btn-new-scan').addEventListener('click', () => {
  showView('intake', 2);
});

// ---------- file dropzone & type switching ----------

const fileInput = document.getElementById('input-file');
const fileDropzone = document.getElementById('file-dropzone');
const fileChosenName = document.getElementById('file-chosen-name');

function updateFileDropLabel(file) {
  if (!fileChosenName) return;
  if (file) {
    const kb = file.size < 1024 ? `${file.size} B` : `${(file.size / 1024).toFixed(1)} KB`;
    fileChosenName.textContent = `${file.name} (${kb})`;
    fileDropzone.classList.add('has-file');
  } else {
    fileChosenName.textContent = 'No file selected (max 25 MB)';
    fileDropzone.classList.remove('has-file');
  }
}

fileInput.addEventListener('change', () => {
  updateFileDropLabel(fileInput.files[0] || null);
});

['dragenter', 'dragover'].forEach((evt) => {
  fileDropzone.addEventListener(evt, (e) => {
    e.preventDefault();
    fileDropzone.classList.add('is-dragover');
  });
});

['dragleave', 'drop'].forEach((evt) => {
  fileDropzone.addEventListener(evt, (e) => {
    e.preventDefault();
    fileDropzone.classList.remove('is-dragover');
  });
});

fileDropzone.addEventListener('drop', (e) => {
  const dropped = e.dataTransfer?.files?.[0];
  if (!dropped) return;
  const dt = new DataTransfer();
  dt.items.add(dropped);
  fileInput.files = dt.files;
  updateFileDropLabel(dropped);
});

const wraps = {
  url: document.getElementById('wrap-url'),
  email: document.getElementById('wrap-email'),
  file: document.getElementById('wrap-file'),
  domain: document.getElementById('wrap-domain'),
};

function switchItemType(type) {
  document.querySelectorAll('.type-btn').forEach((b) => {
    const active = b.dataset.type === type;
    b.classList.toggle('is-active', active);
    b.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  Object.entries(wraps).forEach(([key, node]) => { node.hidden = key !== type; });
  clearErrors(['err-url', 'err-email', 'err-file', 'err-domain']);
}

document.querySelectorAll('.type-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    switchItemType(btn.dataset.type);
    document.getElementById('receipt').hidden = true;
    document.getElementById('intake-report-mount').innerHTML = '';
    updateFlow(2);
  });
});

document.querySelectorAll('.sample-chip').forEach((chip) => {
  chip.addEventListener('click', () => {
    const sample = chip.dataset.sample;
    document.getElementById('receipt').hidden = true;
    document.getElementById('intake-report-mount').innerHTML = '';

    if (sample === 'safe-url') {
      switchItemType('url');
      document.getElementById('input-url').value = 'https://example.com';
    } else if (sample === 'phish-url') {
      switchItemType('url');
      document.getElementById('input-url').value = 'http://paypa1-verify-account.xyz/login/reset-password';
    } else if (sample === 'disp-email') {
      switchItemType('email');
      document.getElementById('input-email').value = 'security-alert@mailinator.com';
    } else if (sample === 'susp-domain') {
      switchItemType('domain');
      document.getElementById('input-domain').value = 'micros0ft-security-update.top';
    } else if (sample === 'eicar-file') {
      switchItemType('file');
      const synthetic = new File([TLOsint.EICAR_STRING], 'eicar-invoice.pdf.exe', { type: 'application/octet-stream' });
      const dt = new DataTransfer();
      dt.items.add(synthetic);
      fileInput.files = dt.files;
      updateFileDropLabel(synthetic);
    }
  });
});

// ---------- validation & threat collection ----------

const PATTERNS = {
  url: /^https?:\/\/[^\s$.?#][^\s]*$/i,
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  domain: /^(?!-)[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$/i,
};

function currentType() {
  return document.querySelector('.type-btn.is-active').dataset.type;
}

function validateItem(type) {
  if (type === 'file') {
    const file = fileInput.files[0];
    if (!file) return { ok: false, error: 'Choose a file to inspect.' };
    if (file.size > 25 * 1024 * 1024) return { ok: false, error: 'File exceeds 25 MB limit.' };
    return { ok: true, value: file.name, file };
  }

  const input = document.getElementById(`input-${type}`);
  let value = input.value.trim();
  if (!value) return { ok: false, error: `Enter a ${type} target to inspect.` };

  if (type === 'email') value = value.toLowerCase();
  if (type === 'domain') value = value.toLowerCase().replace(/^https?:\/\//, '').split('/')[0];

  if (!PATTERNS[type].test(value)) {
    const hint = {
      url: 'Enter a full URL starting with http:// or https://.',
      email: 'Enter a valid email address.',
      domain: 'Enter a domain like example.com.',
    }[type];
    return { ok: false, error: hint };
  }
  return { ok: true, value };
}

function makeReference() {
  const rand = Math.random().toString(36).slice(2, 7).toUpperCase();
  return `TL-${Date.now().toString(36).toUpperCase()}-${rand}`;
}

async function executeScan({ type, value, file, existingRef = null }) {
  const settings = TLStorage.getSettings();
  const ref = existingRef || makeReference();
  const time = new Date().toISOString();

  const receipt = document.getElementById('receipt');
  const status = document.getElementById('receipt-status');
  const progress = document.getElementById('scan-progress');
  const submitBtn = document.getElementById('submit-scan-btn');

  updateFlow(3);
  status.classList.remove('is-error');
  status.textContent = 'VERIFIED // HANDED TO OSINT COLLECTION';
  document.getElementById('receipt-type').textContent = type.toUpperCase();
  document.getElementById('receipt-value').textContent = value;
  document.getElementById('receipt-ref').textContent = ref;
  document.getElementById('receipt-time').textContent = new Date(time).toLocaleString();
  receipt.hidden = false;

  progress.hidden = false;
  progress.textContent = 'INITIALIZING OSINT ENGINES...';
  submitBtn.disabled = true;

  postureBadge.textContent = 'SCANNING...';
  postureBadge.className = 'tele-val mono is-warn';

  updateFlow(4);

  try {
    const osintResult = await TLOsint.runThreatCollection(
      { type, value, file },
      settings,
      (msg) => { progress.textContent = msg; }
    );
    const analysis = TLAdvisor.evaluate({ type, value, osintResult });

    const record = {
      ref,
      type,
      value,
      time,
      osint: osintResult,
      analysis,
    };

    progress.hidden = true;
    status.textContent = 'COLLECTION COMPLETE // DOSSIER GENERATED';

    TLStorage.upsertSubmission(currentUser.email, record);
    updateAlertBadge(currentUser.email);
    renderRecentHistory(currentUser.email);
    renderThreatReport(record, document.getElementById('intake-report-mount'));

    return record;
  } finally {
    submitBtn.disabled = false;
    progress.hidden = true;
  }
}

document.getElementById('form-intake').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!currentUser) return;

  const type = currentType();
  clearErrors(['err-url', 'err-email', 'err-file', 'err-domain']);
  document.getElementById('intake-report-mount').innerHTML = '';

  const result = validateItem(type);
  const receipt = document.getElementById('receipt');
  const status = document.getElementById('receipt-status');

  if (!result.ok) {
    fieldError(`err-${type}`, result.error);
    receipt.hidden = false;
    status.textContent = 'VALIDATION FAILED';
    status.classList.add('is-error');
    document.getElementById('scan-progress').hidden = true;
    document.getElementById('receipt-type').textContent = type.toUpperCase();
    document.getElementById('receipt-value').textContent = '—';
    document.getElementById('receipt-ref').textContent = '—';
    document.getElementById('receipt-time').textContent = new Date().toLocaleString();
    updateFlow(3);
    return;
  }

  await executeScan({ type, value: result.value, file: result.file });
  e.target.reset();
  updateFileDropLabel(null);
});

// ---------- threat report renderer (safe DOM + SVG radial gauge) ----------

function verdictClass(verdict) {
  if (verdict === 'high') return 'is-high';
  if (verdict === 'caution') return 'is-caution';
  return 'is-safe';
}

function checkStatusLabel(status) {
  return {
    clean: 'CLEAN',
    flagged: 'FLAGGED',
    warning: 'WARNING',
    info: 'INFO',
    unavailable: 'UNAVAILABLE',
  }[status] || 'INFO';
}

function buildRadialGauge(score, verdict) {
  const wrap = el('div', 'gauge-box');
  const svgNS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNS, 'svg');
  svg.setAttribute('viewBox', '0 0 96 96');
  svg.setAttribute('class', `gauge-svg ${verdictClass(verdict)}`);

  const r = 38;
  const circ = 2 * Math.PI * r;
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const offset = circ - (clamped / 100) * circ;

  const track = document.createElementNS(svgNS, 'circle');
  track.setAttribute('cx', '48');
  track.setAttribute('cy', '48');
  track.setAttribute('r', String(r));
  track.setAttribute('class', 'gauge-track');

  const arc = document.createElementNS(svgNS, 'circle');
  arc.setAttribute('cx', '48');
  arc.setAttribute('cy', '48');
  arc.setAttribute('r', String(r));
  arc.setAttribute('class', 'gauge-arc');
  arc.setAttribute('stroke-dasharray', circ.toFixed(2));
  arc.setAttribute('stroke-dashoffset', offset.toFixed(2));

  svg.append(track, arc);

  const center = el('div', 'gauge-readout');
  center.append(
    el('strong', `gauge-num mono ${verdictClass(verdict)}`, String(clamped)),
    el('span', 'gauge-max mono', '/100')
  );

  wrap.append(svg, center, el('span', 'score-label mono', 'THREAT INDEX'));
  return wrap;
}

function renderThreatReport(record, mountEl) {
  mountEl.innerHTML = '';
  const { analysis, osint, type, value, ref, time } = record;
  if (!analysis || !osint) return;

  const card = el('section', `report-card instrument-box ${verdictClass(analysis.verdict)}`);
  card.appendChild(el('div', 'reticle-corners'));

  // Alert Banner + Radial Risk Gauge
  const banner = el('div', `alert-banner ${verdictClass(analysis.verdict)}`);
  const bannerLeft = el('div', 'alert-copy');
  const badgeRow = el('div', 'alert-badge-row');
  badgeRow.append(
    el('span', `verdict-pill ${verdictClass(analysis.verdict)}`, analysis.verdictLabel),
    el('span', 'report-ref mono', `${type.toUpperCase()} // ${ref}`)
  );
  bannerLeft.append(badgeRow, el('h3', 'alert-headline', analysis.alertHeadline));
  bannerLeft.append(el('p', 'alert-target mono', value));

  banner.append(bannerLeft, buildRadialGauge(analysis.score, analysis.verdict));
  card.appendChild(banner);

  // Advice Playbook ("What you should do")
  const adviceBox = el('div', 'advice-box');
  adviceBox.appendChild(el('h4', 'section-subhead mono', 'ANALYST PLAYBOOK // RECOMMENDED ACTIONS'));
  const adviceUl = el('ul', 'advice-list');
  analysis.advice.forEach((tip) => {
    adviceUl.appendChild(el('li', null, tip));
  });
  adviceBox.appendChild(adviceUl);
  card.appendChild(adviceBox);

  // Open-Source Database Checks Matrix
  const osintBox = el('div', 'osint-box');
  osintBox.appendChild(el('h4', 'section-subhead mono', `OPEN-SOURCE DATABASES QUERIED (${osint.checks.length})`));
  const grid = el('div', 'osint-grid');

  osint.checks.forEach((chk) => {
    const item = el('div', `osint-item status-${chk.status}`);
    const top = el('div', 'osint-top');
    const titleWrap = el('div');
    titleWrap.append(
      el('div', 'osint-name', chk.name),
      el('div', 'osint-cat mono', chk.category)
    );
    top.append(titleWrap, el('span', `pill pill-${chk.status}`, checkStatusLabel(chk.status)));
    item.appendChild(top);
    item.appendChild(el('p', 'osint-summary', chk.summary));

    if (chk.details && chk.details.length) {
      const detUl = el('ul', 'osint-details');
      chk.details.forEach((d) => detUl.appendChild(el('li', 'mono', d)));
      item.appendChild(detUl);
    }
    grid.appendChild(item);
  });

  osintBox.appendChild(grid);
  card.appendChild(osintBox);

  // External Pivot Links
  if (osint.externalLinks && osint.externalLinks.length) {
    const pivotBox = el('div', 'pivot-box');
    pivotBox.appendChild(el('h4', 'section-subhead mono', 'EXTERNAL OSINT PIVOT PORTALS'));
    const linkRow = el('div', 'pivot-links');
    osint.externalLinks.forEach((lnk) => {
      const a = el('a', 'pivot-link mono', `${lnk.label} ↗`);
      a.href = lnk.url;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      linkRow.appendChild(a);
    });
    pivotBox.appendChild(linkRow);
    card.appendChild(pivotBox);
  }

  const footer = el('div', 'report-footer mono', `DOSSIER GENERATED // ${new Date(time).toLocaleString()}`);
  card.appendChild(footer);

  mountEl.appendChild(card);
}

// ---------- recent history (on intake view) ----------

function renderRecentHistory(email) {
  const list = TLStorage.getHistory(email).slice(0, 6);
  const ul = document.getElementById('history-list');
  const empty = document.getElementById('history-empty');
  ul.innerHTML = '';
  empty.hidden = list.length > 0;

  list.forEach((rec) => {
    const li = el('li', 'history-row');
    const left = el('div', 'h-left');
    const verdict = rec.analysis?.verdict || 'safe';
    left.append(
      el('span', `verdict-dot ${verdictClass(verdict)}`),
      el('span', 'h-type', rec.type.toUpperCase()),
      el('span', 'h-value', rec.value)
    );

    const right = el('div', 'h-right');
    right.append(
      el('span', `pill pill-${verdict === 'high' ? 'flagged' : verdict === 'caution' ? 'warning' : 'clean'}`, `${rec.analysis?.score ?? 0}/100`),
      el('span', 'h-meta mono', new Date(rec.time).toLocaleTimeString())
    );

    li.append(left, right);
    li.addEventListener('click', () => {
      renderThreatReport(rec, document.getElementById('intake-report-mount'));
      document.getElementById('intake-report-mount').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
    ul.appendChild(li);
  });
}

// ---------- threat dashboard ----------

function renderDashboard() {
  if (!currentUser) return;
  const all = TLStorage.getHistory(currentUser.email);

  const safeCount = all.filter((r) => r.analysis?.verdict === 'safe').length;
  const cautionCount = all.filter((r) => r.analysis?.verdict === 'caution').length;
  const highCount = all.filter((r) => r.analysis?.verdict === 'high').length;
  const total = all.length;

  document.getElementById('kpi-total').textContent = String(total);
  document.getElementById('kpi-safe').textContent = String(safeCount);
  document.getElementById('kpi-caution').textContent = String(cautionCount);
  document.getElementById('kpi-high').textContent = String(highCount);

  document.getElementById('ratio-safe').style.width = total ? `${(safeCount / total) * 100}%` : '0%';
  document.getElementById('ratio-caution').style.width = total ? `${(cautionCount / total) * 100}%` : '0%';
  document.getElementById('ratio-high').style.width = total ? `${(highCount / total) * 100}%` : '0%';

  const q = document.getElementById('dash-search').value.trim().toLowerCase();
  const typeFilter = document.getElementById('dash-filter-type').value;
  const verdictFilter = document.getElementById('dash-filter-verdict').value;

  const filtered = all.filter((rec) => {
    if (typeFilter !== 'all' && rec.type !== typeFilter) return false;
    if (verdictFilter !== 'all' && rec.analysis?.verdict !== verdictFilter) return false;
    if (q && !rec.value.toLowerCase().includes(q) && !rec.ref.toLowerCase().includes(q)) return false;
    return true;
  });

  const ul = document.getElementById('dash-list');
  const empty = document.getElementById('dash-empty');
  const mount = document.getElementById('dash-report-mount');
  ul.innerHTML = '';
  empty.hidden = filtered.length > 0;

  filtered.forEach((rec) => {
    const verdict = rec.analysis?.verdict || 'safe';
    const li = el('li', `dash-item ${activeDashRef === rec.ref ? 'is-selected' : ''}`);

    const main = el('div', 'dash-item-main');
    const top = el('div', 'dash-item-top');
    top.append(
      el('span', `verdict-pill ${verdictClass(verdict)}`, `${verdict.toUpperCase()} • ${rec.analysis?.score ?? 0}`),
      el('span', 'h-type', rec.type.toUpperCase()),
      el('span', 'mono dash-ref', rec.ref),
      el('span', 'h-meta mono', new Date(rec.time).toLocaleString())
    );
    main.append(
      top,
      el('div', 'dash-val mono', rec.value),
      el('div', 'dash-headline', rec.analysis?.alertHeadline || '')
    );

    const actions = el('div', 'dash-item-actions');
    const viewBtn = el('button', 'btn-ghost btn-sm', 'Inspect');
    viewBtn.type = 'button';
    viewBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      activeDashRef = rec.ref;
      renderDashboard();
      renderThreatReport(rec, mount);
      mount.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });

    if (rec.type !== 'file') {
      const rescanBtn = el('button', 'btn-ghost btn-sm', 'Re-scan');
      rescanBtn.type = 'button';
      rescanBtn.addEventListener('click', async (e) => {
        e.stopPropagation();
        rescanBtn.disabled = true;
        rescanBtn.textContent = 'Scanning...';
        const updated = await executeScan({ type: rec.type, value: rec.value, existingRef: rec.ref });
        activeDashRef = updated.ref;
        renderDashboard();
        renderThreatReport(updated, mount);
      });
      actions.appendChild(rescanBtn);
    }

    const delBtn = el('button', 'btn-ghost btn-sm btn-danger-ghost', 'Delete');
    delBtn.type = 'button';
    delBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      TLStorage.deleteSubmission(currentUser.email, rec.ref);
      if (activeDashRef === rec.ref) {
        activeDashRef = null;
        mount.innerHTML = '';
      }
      updateAlertBadge(currentUser.email);
      renderDashboard();
    });

    actions.append(viewBtn, delBtn);
    li.append(main, actions);
    li.addEventListener('click', () => {
      activeDashRef = rec.ref;
      renderDashboard();
      renderThreatReport(rec, mount);
    });
    ul.appendChild(li);
  });

  if (activeDashRef) {
    const selected = filtered.find((r) => r.ref === activeDashRef);
    if (selected) renderThreatReport(selected, mount);
    else mount.innerHTML = '';
  }
}

['dash-search', 'dash-filter-type', 'dash-filter-verdict'].forEach((id) => {
  document.getElementById(id).addEventListener('input', renderDashboard);
  document.getElementById(id).addEventListener('change', renderDashboard);
});

function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

document.getElementById('export-json').addEventListener('click', () => {
  if (!currentUser) return;
  const data = TLStorage.getHistory(currentUser.email);
  triggerDownload(`threatlens-report-${Date.now()}.json`, JSON.stringify(data, null, 2), 'application/json');
});

document.getElementById('export-csv').addEventListener('click', () => {
  if (!currentUser) return;
  const rows = TLStorage.getHistory(currentUser.email);
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const header = ['Reference', 'Time', 'Type', 'Value', 'Score', 'Verdict', 'Alert Headline', 'Primary Advice'];
  const lines = [
    header.join(','),
    ...rows.map((r) => [
      esc(r.ref),
      esc(r.time),
      esc(r.type),
      esc(r.value),
      esc(r.analysis?.score ?? 0),
      esc(r.analysis?.verdictLabel ?? ''),
      esc(r.analysis?.alertHeadline ?? ''),
      esc((r.analysis?.advice || []).join(' | ')),
    ].join(',')),
  ];
  triggerDownload(`threatlens-log-${Date.now()}.csv`, lines.join('\n'), 'text/csv');
});

document.getElementById('clear-history').addEventListener('click', () => {
  if (!currentUser) return;
  TLStorage.clearHistory(currentUser.email);
  activeDashRef = null;
  document.getElementById('dash-report-mount').innerHTML = '';
  updateAlertBadge(currentUser.email);
  renderDashboard();
});

// ---------- OSINT sources & settings ----------

function loadSettingsIntoUI() {
  const s = TLStorage.getSettings();
  document.getElementById('opt-live-osint').checked = s.enableLiveOsint !== false;
  document.getElementById('opt-blocklists').checked = s.enableBlocklists !== false;
  document.getElementById('opt-vt-key').value = s.vtApiKey || '';
}

document.getElementById('save-settings').addEventListener('click', () => {
  const settings = {
    enableLiveOsint: document.getElementById('opt-live-osint').checked,
    enableBlocklists: document.getElementById('opt-blocklists').checked,
    vtApiKey: document.getElementById('opt-vt-key').value.trim(),
  };
  TLStorage.saveSettings(settings);
  const msg = document.getElementById('settings-msg');
  msg.textContent = 'Configuration committed.';
  setTimeout(() => { msg.textContent = ''; }, 2500);
});

document.getElementById('ping-sources').addEventListener('click', async () => {
  const btn = document.getElementById('ping-sources');
  const ul = document.getElementById('source-ping-list');
  btn.disabled = true;
  btn.textContent = 'Probing...';
  ul.innerHTML = '';
  ul.appendChild(el('li', 'ping-item mono', 'Probing live open-source endpoints...'));

  const results = await TLOsint.pingSources();
  ul.innerHTML = '';
  results.forEach((r) => {
    const li = el('li', 'ping-item');
    li.append(
      el('span', null, r.name),
      el('span', `pill ${r.ok ? 'pill-clean' : 'pill-warning'}`, r.ok ? `ONLINE (${r.ms} ms)` : `${r.status} (${r.ms} ms)`)
    );
    ul.appendChild(li);
  });

  btn.disabled = false;
  btn.textContent = 'Probe All Feeds';
});

// ---------- boot ----------

(function init() {
  const session = TLStorage.getSession();
  if (session) {
    const users = TLStorage.getUsers();
    const user = users[session.email];
    if (user) {
      enterIntake(user);
      return;
    }
  }
  showView('signin', 1);
})();
