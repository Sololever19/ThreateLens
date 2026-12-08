// ThreatLens — Local Storage, Salted Password Hashing & Submission Persistence

const TLStorage = (() => {
  const USERS_KEY = 'threatlens_users';
  const SESSION_KEY = 'threatlens_session';
  const SETTINGS_KEY = 'threatlens_settings';
  const MAX_HISTORY = 50;

  function safeParse(raw, fallback) {
    try {
      const parsed = JSON.parse(raw);
      return parsed ?? fallback;
    } catch {
      return fallback;
    }
  }

  // Pure-JS SHA-256 fallback in case crypto.subtle is unavailable (e.g. non-localhost HTTP)
  function sha256Fallback(bytes) {
    const K = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]);
    const H = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    const len = bytes.length;
    const bitLen = len * 8;
    const paddedLen = Math.ceil((len + 9) / 64) * 64;
    const padded = new Uint8Array(paddedLen);
    padded.set(bytes);
    padded[len] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);

    const W = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));

    for (let i = 0; i < paddedLen; i += 64) {
      for (let t = 0; t < 16; t++) W[t] = view.getUint32(i + t * 4, false);
      for (let t = 16; t < 64; t++) {
        const s0 = rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >>> 3);
        const s1 = rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >>> 10);
        W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let t = 0; t < 64; t++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + K[t] + W[t]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    return Array.from(H).map((x) => x.toString(16).padStart(8, '0')).join('');
  }

  async function sha256Hex(input) {
    const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input);
    if (window.crypto && window.crypto.subtle) {
      const digest = await window.crypto.subtle.digest('SHA-256', bytes);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }
    return sha256Fallback(bytes);
  }

  async function sha1Hex(input) {
    const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input);
    if (window.crypto && window.crypto.subtle) {
      const digest = await window.crypto.subtle.digest('SHA-1', bytes);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }
    return null;
  }

  function randomSalt() {
    const arr = new Uint8Array(12);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(arr);
    } else {
      for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
    }
    return Array.from(arr).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function hashPassword(password, salt) {
    return sha256Hex(`${salt}:${password}`);
  }

  function getUsers() {
    return safeParse(localStorage.getItem(USERS_KEY), {});
  }

  function saveUsers(users) {
    localStorage.setItem(USERS_KEY, JSON.stringify(users));
  }

  async function registerUser({ name, email, password }) {
    const users = getUsers();
    if (users[email]) return { ok: false, error: 'An account with this email already exists.' };
    const salt = randomSalt();
    const passwordHash = await hashPassword(password, salt);
    const user = {
      name,
      email,
      salt,
      passwordHash,
      createdAt: new Date().toISOString(),
    };
    users[email] = user;
    saveUsers(users);
    return { ok: true, user };
  }

  async function authenticateUser(email, password) {
    const users = getUsers();
    const user = users[email];
    if (!user) return { ok: false };

    // Upgrade legacy plaintext user records seamlessly if present
    if (user.password && !user.passwordHash) {
      if (user.password !== password) return { ok: false };
      const salt = randomSalt();
      user.salt = salt;
      user.passwordHash = await hashPassword(password, salt);
      delete user.password;
      users[email] = user;
      saveUsers(users);
      return { ok: true, user };
    }

    const candidateHash = await hashPassword(password, user.salt || '');
    if (candidateHash !== user.passwordHash) return { ok: false };
    return { ok: true, user };
  }

  function getSession() {
    return safeParse(localStorage.getItem(SESSION_KEY), null);
  }

  function setSession(email) {
    localStorage.setItem(SESSION_KEY, JSON.stringify({ email, signedInAt: new Date().toISOString() }));
  }

  function clearSession() {
    localStorage.removeItem(SESSION_KEY);
  }

  function historyKey(email) {
    return `threatlens_history_${email}`;
  }

  function getHistory(email) {
    return safeParse(localStorage.getItem(historyKey(email)), []);
  }

  function saveHistory(email, list) {
    localStorage.setItem(historyKey(email), JSON.stringify(list.slice(0, MAX_HISTORY)));
  }

  function upsertSubmission(email, record) {
    const list = getHistory(email);
    const idx = list.findIndex((item) => item.ref === record.ref);
    if (idx >= 0) {
      list[idx] = record;
    } else {
      list.unshift(record);
    }
    saveHistory(email, list);
  }

  function deleteSubmission(email, ref) {
    const list = getHistory(email).filter((item) => item.ref !== ref);
    saveHistory(email, list);
  }

  function clearHistory(email) {
    localStorage.removeItem(historyKey(email));
  }

  function getSettings() {
    return safeParse(localStorage.getItem(SETTINGS_KEY), {
      vtApiKey: '',
      enableLiveOsint: true,
      enableBlocklists: true,
    });
  }

  function saveSettings(settings) {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
  }

  return {
    sha256Hex,
    sha1Hex,
    registerUser,
    authenticateUser,
    getUsers,
    getSession,
    setSession,
    clearSession,
    getHistory,
    upsertSubmission,
    deleteSubmission,
    clearHistory,
    getSettings,
    saveSettings,
  };
})();
