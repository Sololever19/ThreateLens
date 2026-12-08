// ThreatLens — Open-Source Threat Intelligence & Client-Side Inspection Engine

const TLOsint = (() => {
  const RISKY_TLDS = new Set([
    'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'top', 'xyz', 'click',
    'icu', 'buzz', 'work', 'rest', 'cam', 'monster', 'surf', 'cfd', 'sbs',
  ]);

  const URL_SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'rebrand.ly', 'tiny.cc',
  ]);

  const PROTECTED_BRANDS = [
    'google', 'microsoft', 'apple', 'amazon', 'paypal', 'netflix', 'github',
    'facebook', 'instagram', 'whatsapp', 'linkedin', 'dropbox', 'adobe',
    'coinbase', 'binance', 'metamask', 'chase', 'wellsfargo', 'bankofamerica',
    'citibank', 'outlook', 'office365', 'icloud', 'steam', 'discord',
  ];

  const PHISHING_KEYWORDS = [
    'login', 'signin', 'sign-in', 'verify', 'verification', 'reset-password',
    'password', 'security', 'update', 'confirm', 'wallet', 'airdrop',
    'claim', 'billing', 'invoice', 'suspended', 'unlock', 'webscr', 'auth',
  ];

  const RISKY_PORTS = {
    21: 'FTP (cleartext)',
    22: 'SSH',
    23: 'Telnet (insecure cleartext)',
    25: 'SMTP',
    135: 'MSRPC',
    139: 'NetBIOS',
    445: 'SMB (ransomware/worm vector)',
    1433: 'MSSQL exposed',
    3306: 'MySQL exposed',
    3389: 'RDP exposed (brute-force target)',
    5432: 'PostgreSQL exposed',
    5900: 'VNC remote desktop exposed',
    6379: 'Redis exposed',
    27017: 'MongoDB exposed',
  };

  const DANGEROUS_EXTENSIONS = new Set([
    'exe', 'dll', 'scr', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse',
    'wsf', 'hta', 'msi', 'msp', 'lnk', 'iso', 'img', 'vhd', 'reg',
    'docm', 'xlsm', 'pptm', 'apk', 'jar', 'sh', 'elf',
  ]);

  const EICAR_STRING = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
  // Standard SHA-256 of the 68-byte EICAR string
  const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

  // In-memory cache for open-source blocklists & IANA RDAP bootstrap fetched during this session
  const feedCache = {
    disposable: null,
    scamsniffer: null,
    blocklistPhishing: null,
    rdapServices: null,
  };

  async function fetchWithTimeout(url, options = {}, timeoutMs = 6000) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, { ...options, signal: controller.signal });
      return res;
    } finally {
      clearTimeout(timer);
    }
  }

  function extractApexDomain(hostname) {
    const clean = hostname.toLowerCase().replace(/\.+$/, '');
    const parts = clean.split('.').filter(Boolean);
    if (parts.length <= 2) return clean;
    // Handle common two-level ccTLDs (co.uk, com.au, co.in, etc.)
    const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    const ccSecond = new Set(['co.uk', 'org.uk', 'ac.uk', 'com.au', 'net.au', 'co.in', 'org.in', 'com.br', 'co.jp']);
    if (ccSecond.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return parts.slice(-2).join('.');
  }

  function isIpAddress(host) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      return host.split('.').every((n) => Number(n) >= 0 && Number(n) <= 255);
    }
    return /^\[?[0-9a-fA-F:]+\]?$/.test(host) && host.includes(':');
  }

  function levenshtein(a, b) {
    const m = a.length;
    const n = b.length;
    const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) dp[i][0] = i;
    for (let j = 0; j <= n; j++) dp[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      }
    }
    return dp[m][n];
  }

  function normalizeLookalike(str) {
    return str
      .toLowerCase()
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/4/g, 'a')
      .replace(/5/g, 's')
      .replace(/7/g, 't')
      .replace(/rn/g, 'm')
      .replace(/vv/g, 'w');
  }

  function detectBrandImpersonation(hostname) {
    const lower = hostname.toLowerCase();
    const apex = extractApexDomain(lower);
    const label = apex.split('.')[0];
    const normLabel = normalizeLookalike(label);
    const matches = [];

    for (const brand of PROTECTED_BRANDS) {
      // Exact legitimate domain? Skip flagging
      if (apex === `${brand}.com` || apex === `${brand}.org` || apex === `${brand}.net` || apex === `${brand}.io`) {
        continue;
      }
      // Brand keyword embedded in a non-official domain (e.g., paypal-verify.xyz or login-microsoft.com)
      if (lower.includes(brand)) {
        matches.push({ brand, reason: `Contains brand name "${brand}" on unofficial domain "${apex}"` });
        continue;
      }
      // Typosquatting / homoglyph substitution (e.g., paypa1, micros0ft, g00gle)
      if (normLabel === brand && label !== brand) {
        matches.push({ brand, reason: `Lookalike character substitution mimicking "${brand}"` });
        continue;
      }
      if (label.length >= 5 && Math.abs(label.length - brand.length) <= 1 && levenshtein(normLabel, brand) === 1) {
        matches.push({ brand, reason: `Typosquatting distance-1 match to "${brand}"` });
      }
    }
    return matches;
  }

  // ---------- DoH (Cloudflare + Google fallback) ----------

  async function queryDoH(name, type = 'A', provider = 'cloudflare') {
    const endpoint = provider === 'security'
      ? `https://security.cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`
      : provider === 'google'
        ? `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`
        : `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;

    const res = await fetchWithTimeout(endpoint, {
      headers: { Accept: 'application/dns-json' },
    }, 5500);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  async function resolvePublicDns(domain) {
    const types = ['A', 'AAAA', 'MX', 'NS', 'TXT'];
    const results = { provider: 'Cloudflare DoH', records: {}, status: null, dmarc: [] };

    const fetchType = async (name, type) => {
      try {
        return await queryDoH(name, type, 'cloudflare');
      } catch {
        results.provider = 'Google DoH';
        return queryDoH(name, type, 'google');
      }
    };

    const responses = await Promise.allSettled([
      ...types.map((t) => fetchType(domain, t)),
      fetchType(`_dmarc.${domain}`, 'TXT'),
    ]);

    const fulfilledCount = responses.filter((r) => r.status === 'fulfilled' && r.value).length;
    if (fulfilledCount === 0) return null;

    types.forEach((t, idx) => {
      const r = responses[idx];
      if (r.status === 'fulfilled' && r.value) {
        if (t === 'A') results.status = r.value.Status;
        results.records[t] = (r.value.Answer || []).map((ans) =>
          String(ans.data || '').replace(/^"|"$/g, '').replace(/"\s+"/g, '')
        );
      } else {
        results.records[t] = [];
      }
    });

    const dmarcRes = responses[types.length];
    if (dmarcRes.status === 'fulfilled' && dmarcRes.value && dmarcRes.value.Answer) {
      results.dmarc = dmarcRes.value.Answer.map((ans) =>
        String(ans.data || '').replace(/^"|"$/g, '').replace(/"\s+"/g, '')
      );
    }

    return results;
  }

  async function checkCloudflareSecurityDns(domain, standardIps) {
    const check = {
      id: 'cf_security_dns',
      name: 'Cloudflare Security DNS (1.1.1.2)',
      category: 'Live DNS Threat Sinkhole',
      status: 'clean',
      summary: 'Not blocked by Cloudflare malware/phishing resolver.',
      details: [],
    };

    try {
      const data = await queryDoH(domain, 'A', 'security');
      const answers = (data.Answer || []).map((a) => a.data);
      const comments = Array.isArray(data.Comment) ? data.Comment.join(' ') : String(data.Comment || '');
      const hasZeroIp = answers.some((ip) => ip === '0.0.0.0' || ip === '::');
      const isFiltered = /filtered|blocked|malware|phishing/i.test(comments);

      if (hasZeroIp || isFiltered || (standardIps.length > 0 && data.Status === 0 && answers.length === 0)) {
        check.status = 'flagged';
        check.summary = 'BLOCKED by Cloudflare Security DNS (malware/phishing sinkhole).';
        check.details.push(`Security resolver returned: ${answers.join(', ') || comments || 'Filtered (0.0.0.0)'}`);
      } else if (answers.length > 0) {
        check.details.push(`Resolved normally via security resolver (${answers.slice(0, 3).join(', ')})`);
      } else {
        check.status = 'info';
        check.summary = 'Domain does not resolve to an active IPv4 address.';
      }
    } catch (err) {
      check.status = 'unavailable';
      check.summary = `Could not reach Cloudflare Security DNS (${err.message}).`;
    }
    return check;
  }

  // ---------- Shodan InternetDB ----------

  async function checkShodanInternetDB(ip) {
    const check = {
      id: 'shodan_internetdb',
      name: 'Shodan InternetDB',
      category: 'IP Ports, CVEs & Exposure',
      status: 'clean',
      summary: `No exposed ports or CVEs indexed for ${ip}.`,
      details: [],
      raw: null,
    };

    try {
      const res = await fetchWithTimeout(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, {}, 5500);
      if (res.status === 404) {
        check.details.push(`IP ${ip} has no open-port/CVE findings in Shodan InternetDB.`);
        return check;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      check.raw = data;

      const ports = data.ports || [];
      const vulns = data.vulns || [];
      const tags = data.tags || [];
      const hostnames = data.hostnames || [];

      const riskyOpen = ports.filter((p) => RISKY_PORTS[p]);
      const badTags = tags.filter((t) => /compromised|malware|doublepulsar|botnet|tor|c2/i.test(t));

      if (vulns.length > 0 || badTags.length > 0) {
        check.status = 'flagged';
        check.summary = `Host ${ip} reports ${vulns.length} known CVE(s) and ${ports.length} open port(s).`;
      } else if (riskyOpen.length > 0) {
        check.status = 'warning';
        check.summary = `Host ${ip} exposes ${riskyOpen.length} sensitive port(s): ${riskyOpen.join(', ')}.`;
      } else if (ports.length > 0) {
        check.status = 'info';
        check.summary = `Host ${ip} exposes ${ports.length} port(s): ${ports.join(', ')}.`;
      }

      if (ports.length) {
        const portDesc = ports.map((p) => (RISKY_PORTS[p] ? `${p} (${RISKY_PORTS[p]})` : String(p)));
        check.details.push(`Open ports: ${portDesc.join(', ')}`);
      }
      if (vulns.length) {
        check.details.push(`Known CVEs (${vulns.length}): ${vulns.slice(0, 8).join(', ')}${vulns.length > 8 ? '…' : ''}`);
      }
      if (tags.length) check.details.push(`Tags: ${tags.join(', ')}`);
      if (hostnames.length) check.details.push(`Hostnames: ${hostnames.slice(0, 4).join(', ')}`);
    } catch (err) {
      check.status = 'unavailable';
      check.summary = `Shodan InternetDB unavailable (${err.message}).`;
    }
    return check;
  }

  // ---------- RDAP (Domain Age & Registrar) ----------

  async function getRdapBaseUrl(tld) {
    if (!feedCache.rdapServices) {
      const res = await fetchWithTimeout('https://data.iana.org/rdap/dns.json', {}, 6000);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      const map = new Map();
      for (const [tlds, urls] of (json.services || [])) {
        if (Array.isArray(urls) && urls.length) {
          const base = urls[0].replace(/\/+$/, '');
          for (const t of tlds) map.set(String(t).toLowerCase(), base);
        }
      }
      feedCache.rdapServices = map;
    }
    return feedCache.rdapServices.get(tld.toLowerCase()) || 'https://rdap.org';
  }

  async function checkRdapDomain(apexDomain) {
    const check = {
      id: 'rdap',
      name: 'RDAP Domain Registry (IANA Bootstrap)',
      category: 'Domain Age & Ownership',
      status: 'info',
      summary: 'Domain registration metadata checked.',
      details: [],
    };

    try {
      const tld = apexDomain.split('.').pop();
      const baseUrl = await getRdapBaseUrl(tld);
      const res = await fetchWithTimeout(`${baseUrl}/domain/${encodeURIComponent(apexDomain)}`, {
        headers: { Accept: 'application/rdap+json, application/json' },
      }, 6000);
      if (res.status === 404) {
        check.status = 'warning';
        check.summary = `Domain "${apexDomain}" was not found in RDAP (unregistered or invalid).`;
        return check;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();

      const events = data.events || [];
      const regEvent = events.find((e) => e.eventAction === 'registration');
      const expEvent = events.find((e) => e.eventAction === 'expiration');

      let registrar = '';
      if (Array.isArray(data.entities)) {
        const regEnt = data.entities.find((ent) => Array.isArray(ent.roles) && ent.roles.includes('registrar'));
        if (regEnt && regEnt.vcardArray && Array.isArray(regEnt.vcardArray[1])) {
          const fn = regEnt.vcardArray[1].find((item) => item[0] === 'fn');
          if (fn && fn[3]) registrar = String(fn[3]);
        }
      }

      if (regEvent && regEvent.eventDate) {
        const created = new Date(regEvent.eventDate);
        const ageDays = Math.floor((Date.now() - created.getTime()) / (1000 * 60 * 60 * 24));
        check.details.push(`Registered: ${created.toLocaleDateString()} (${ageDays} days old)`);
        if (ageDays < 30) {
          check.status = 'flagged';
          check.summary = `Newly registered domain (${ageDays} days old) — common phishing indicator.`;
        } else if (ageDays < 90) {
          check.status = 'warning';
          check.summary = `Young domain (${ageDays} days old) — verify trustworthiness.`;
        } else {
          check.status = 'clean';
          check.summary = `Established domain (${ageDays} days old).`;
        }
      } else {
        check.summary = 'RDAP record retrieved (registration date not disclosed).';
      }

      if (expEvent && expEvent.eventDate) {
        check.details.push(`Expires: ${new Date(expEvent.eventDate).toLocaleDateString()}`);
      }
      if (registrar) check.details.push(`Registrar: ${registrar}`);
      if (Array.isArray(data.status) && data.status.length) {
        check.details.push(`EPP status: ${data.status.slice(0, 4).join(', ')}`);
      }
    } catch {
      check.status = 'unavailable';
      check.summary = 'Registry RDAP server blocked browser CORS or timed out.';
      check.details.push('Some ccTLD/TLD RDAP servers restrict direct browser queries; use the external WHOIS/RDAP link below if needed.');
    }
    return check;
  }

  // ---------- GitHub / jsDelivr Open-Source Threat Feeds ----------

  async function loadDisposableDomains() {
    if (feedCache.disposable) return feedCache.disposable;
    const res = await fetchWithTimeout(
      'https://cdn.jsdelivr.net/gh/disposable/disposable-email-domains@master/domains.json',
      {},
      6500
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const list = await res.json();
    feedCache.disposable = new Set(list.map((d) => String(d).toLowerCase()));
    return feedCache.disposable;
  }

  async function loadScamSnifferDomains() {
    if (feedCache.scamsniffer) return feedCache.scamsniffer;
    const res = await fetchWithTimeout(
      'https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json',
      {},
      6500
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const list = await res.json();
    feedCache.scamsniffer = new Set(list.map((d) => String(d).toLowerCase()));
    return feedCache.scamsniffer;
  }

  async function loadBlocklistPhishing() {
    if (feedCache.blocklistPhishing) return feedCache.blocklistPhishing;
    const res = await fetchWithTimeout(
      'https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt',
      {},
      7500
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    const set = new Set();
    const lines = text.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line.startsWith('#')) continue;
      // Format: "0.0.0.0 malicious.example" or "malicious.example"
      const parts = line.split(/\s+/);
      const dom = parts.length > 1 ? parts[1] : parts[0];
      if (dom) set.add(dom.toLowerCase());
    }
    feedCache.blocklistPhishing = set;
    return set;
  }

  async function checkOpenSourceBlocklists(hostname, apexDomain, includeDisposable) {
    const checks = [];

    // 1. Disposable Email Domains (relevant for email & domain)
    if (includeDisposable) {
      const dispCheck = {
        id: 'disposable_domains',
        name: 'Disposable Email Domains OSINT',
        category: 'Throwaway / Burner Domain Feed',
        status: 'clean',
        summary: 'Not listed as a disposable/temporary email provider.',
        details: [],
      };
      try {
        const set = await loadDisposableDomains();
        if (set.has(hostname) || set.has(apexDomain)) {
          dispCheck.status = 'flagged';
          dispCheck.summary = `Listed in disposable-email-domains (${set.size.toLocaleString()} domains).`;
          dispCheck.details.push(`Domain "${apexDomain}" is a known temporary/burner email service.`);
        } else {
          dispCheck.details.push(`Checked against ${set.size.toLocaleString()} known disposable providers.`);
        }
      } catch (err) {
        dispCheck.status = 'unavailable';
        dispCheck.summary = `Feed unavailable (${err.message}).`;
      }
      checks.push(dispCheck);
    }

    // 2. ScamSniffer Phishing & Drainer Feed
    const scamCheck = {
      id: 'scamsniffer',
      name: 'ScamSniffer Open-Source Blacklist',
      category: 'Phishing & Drainer Domains',
      status: 'clean',
      summary: 'Not listed in ScamSniffer phishing/drainer database.',
      details: [],
    };
    try {
      const set = await loadScamSnifferDomains();
      if (set.has(hostname) || set.has(apexDomain)) {
        scamCheck.status = 'flagged';
        scamCheck.summary = `MATCH FOUND in ScamSniffer blacklist (${set.size.toLocaleString()} domains)!`;
        scamCheck.details.push(`Flagged domain: ${set.has(hostname) ? hostname : apexDomain}`);
      } else {
        scamCheck.details.push(`Checked against ${set.size.toLocaleString()} active scam/phishing domains.`);
      }
    } catch (err) {
      scamCheck.status = 'unavailable';
      scamCheck.summary = `ScamSniffer feed unavailable (${err.message}).`;
    }
    checks.push(scamCheck);

    // 3. BlockList Project Phishing Feed
    const blCheck = {
      id: 'blocklist_phishing',
      name: 'BlockList Project — Phishing Feed',
      category: 'Community Phishing Blocklist',
      status: 'clean',
      summary: 'Not listed in BlockList Project phishing feed.',
      details: [],
    };
    try {
      const set = await loadBlocklistPhishing();
      if (set.has(hostname) || set.has(apexDomain)) {
        blCheck.status = 'flagged';
        blCheck.summary = `MATCH FOUND in BlockList Project phishing feed (${set.size.toLocaleString()} domains)!`;
        blCheck.details.push(`Flagged domain: ${set.has(hostname) ? hostname : apexDomain}`);
      } else {
        blCheck.details.push(`Checked against ${set.size.toLocaleString()} community-reported phishing domains.`);
      }
    } catch (err) {
      blCheck.status = 'unavailable';
      blCheck.summary = `BlockList phishing feed unavailable (${err.message}).`;
    }
    checks.push(blCheck);

    return checks;
  }

  // ---------- Optional VirusTotal API v3 ----------

  async function checkVirusTotal(type, target, apiKey) {
    if (!apiKey) return null;
    const check = {
      id: 'virustotal',
      name: 'VirusTotal API v3',
      category: 'Multi-Engine Cloud Scanner',
      status: 'info',
      summary: 'VirusTotal queried.',
      details: [],
    };

    try {
      let url = '';
      if (type === 'domain') url = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(target)}`;
      else if (type === 'url') {
        const id = btoa(target).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        url = `https://www.virustotal.com/api/v3/urls/${id}`;
      } else if (type === 'file') {
        url = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(target)}`;
      } else {
        return null;
      }

      const res = await fetchWithTimeout(url, { headers: { 'x-apikey': apiKey } }, 6000);
      if (res.status === 404) {
        check.status = 'info';
        check.summary = 'No prior VirusTotal report for this indicator.';
        return check;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      const stats = json?.data?.attributes?.last_analysis_stats;
      if (stats) {
        const mal = stats.malicious || 0;
        const susp = stats.suspicious || 0;
        const total = mal + susp + (stats.harmless || 0) + (stats.undetected || 0);
        if (mal > 0) {
          check.status = 'flagged';
          check.summary = `VirusTotal: ${mal}/${total} security vendors flagged this as malicious.`;
        } else if (susp > 0) {
          check.status = 'warning';
          check.summary = `VirusTotal: ${susp}/${total} security vendors marked this suspicious.`;
        } else {
          check.status = 'clean';
          check.summary = `VirusTotal: 0/${total} detections (clean).`;
        }
        check.details.push(`Malicious: ${mal}, Suspicious: ${susp}, Harmless: ${stats.harmless || 0}, Undetected: ${stats.undetected || 0}`);
      }
    } catch (err) {
      check.status = 'unavailable';
      check.summary = `VirusTotal query blocked or failed (${err.message}).`;
      check.details.push('Note: VirusTotal API v3 often blocks direct browser CORS; use the VirusTotal pivot link below.');
    }
    return check;
  }

  // ---------- Heuristic Analysis ----------

  function analyzeUrlHeuristics(rawUrl) {
    const findings = [];
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return { findings: [{ severity: 'high', title: 'Malformed URL', detail: 'URL could not be parsed cleanly.' }], hostname: '' };
    }

    const hostname = parsed.hostname.toLowerCase();
    const apex = extractApexDomain(hostname);
    const tld = apex.split('.').pop();

    if (parsed.protocol === 'http:') {
      findings.push({ severity: 'medium', title: 'Unencrypted HTTP protocol', detail: 'Traffic over HTTP is unencrypted and vulnerable to interception or spoofing.' });
    }
    if (parsed.username || parsed.password || rawUrl.includes('@')) {
      findings.push({ severity: 'high', title: 'Embedded credentials ("@" trick)', detail: 'URLs containing "@" can mask the real destination host after the "@" symbol.' });
    }
    if (isIpAddress(hostname)) {
      findings.push({ severity: 'high', title: 'Direct IP address host', detail: 'Legitimate services rarely serve user login/action pages via raw IP literals.' });
    }
    if (parsed.port && !['80', '443', ''].includes(parsed.port)) {
      findings.push({ severity: 'medium', title: `Non-standard port (:${parsed.port})`, detail: 'Phishing kits and C2 panels frequently run on unusual ports.' });
    }
    if (hostname.includes('xn--')) {
      findings.push({ severity: 'high', title: 'Punycode / IDN homograph domain', detail: 'Domain uses "xn--" encoding, which can visually imitate Latin characters with Unicode lookalikes.' });
    }
    if (URL_SHORTENERS.has(apex)) {
      findings.push({ severity: 'medium', title: 'URL shortener detected', detail: `Shortener (${apex}) hides the true destination until clicked.` });
    }
    if (RISKY_TLDS.has(tld)) {
      findings.push({ severity: 'medium', title: `High-abuse TLD (.${tld})`, detail: `The .${tld} TLD is disproportionately used in spam and phishing campaigns.` });
    }

    const subCount = hostname.split('.').length - apex.split('.').length;
    if (subCount >= 3) {
      findings.push({ severity: 'medium', title: `Deep subdomain nesting (${subCount} levels)`, detail: 'Attackers stack subdomains (e.g. login.paypal.com.evil.xyz) to deceive users.' });
    }

    const fullPath = `${parsed.pathname}${parsed.search}`.toLowerCase();
    const matchedKeywords = PHISHING_KEYWORDS.filter((kw) => fullPath.includes(kw) || hostname.includes(kw));
    if (matchedKeywords.length > 0 && !PROTECTED_BRANDS.some((b) => apex === `${b}.com`)) {
      findings.push({
        severity: matchedKeywords.length >= 2 ? 'high' : 'low',
        title: 'Credential/lure keywords in URL',
        detail: `Found keywords: ${matchedKeywords.slice(0, 5).join(', ')}.`,
      });
    }

    if (rawUrl.length > 110) {
      findings.push({ severity: 'low', title: `Unusually long URL (${rawUrl.length} chars)`, detail: 'Long query strings can conceal tracking tokens or redirect payloads.' });
    }

    const brandHits = detectBrandImpersonation(hostname);
    brandHits.forEach((hit) => {
      findings.push({ severity: 'high', title: `Possible ${hit.brand} impersonation`, detail: hit.reason });
    });

    return { findings, hostname, apex };
  }

  function analyzeDomainHeuristics(domain) {
    const hostname = domain.toLowerCase();
    const apex = extractApexDomain(hostname);
    const tld = apex.split('.').pop();
    const findings = [];

    if (hostname.includes('xn--')) {
      findings.push({ severity: 'high', title: 'Punycode / IDN homograph domain', detail: 'Uses "xn--" internationalized encoding often abused for visual lookalike attacks.' });
    }
    if (RISKY_TLDS.has(tld)) {
      findings.push({ severity: 'medium', title: `High-abuse TLD (.${tld})`, detail: `The .${tld} top-level domain sees elevated phishing/malware registration rates.` });
    }
    if (URL_SHORTENERS.has(apex)) {
      findings.push({ severity: 'low', title: 'URL shortener domain', detail: 'Can redirect to hidden third-party destinations.' });
    }
    const brandHits = detectBrandImpersonation(hostname);
    brandHits.forEach((hit) => {
      findings.push({ severity: 'high', title: `Possible ${hit.brand} impersonation`, detail: hit.reason });
    });

    return { findings, hostname, apex };
  }

  function analyzeEmailHeuristics(email) {
    const [localPart, domainPart] = email.toLowerCase().split('@');
    const domResult = analyzeDomainHeuristics(domainPart);
    const findings = [...domResult.findings];

    const freeProviders = new Set(['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'proton.me', 'protonmail.com', 'icloud.com']);
    if (freeProviders.has(domResult.apex) && /(support|security|billing|admin|helpdesk|verify|paypal|bank|hr|ceo)/i.test(localPart)) {
      findings.push({
        severity: 'medium',
        title: 'Official-sounding username on free webmail',
        detail: `"${localPart}@${domResult.apex}" uses an institutional/support handle on a free public provider.`,
      });
    }
    if (localPart.includes('+')) {
      findings.push({ severity: 'low', title: 'Sub-addressed email ("+" alias)', detail: 'Contains a "+" tag alias; legitimate for filtering, sometimes used to create multiple accounts.' });
    }

    return { findings, hostname: domResult.hostname, apex: domResult.apex, localPart };
  }

  // ---------- File Binary & Hash Inspector ----------

  function detectMagicSignature(bytes) {
    if (bytes.length < 4) return { label: 'Very small / raw data', extGroup: null };
    const hex = (n) => Array.from(bytes.slice(0, n)).map((b) => b.toString(16).padStart(2, '0')).join('');
    const ascii4 = String.fromCharCode(...bytes.slice(0, 4));
    const ascii8 = String.fromCharCode(...bytes.slice(0, Math.min(8, bytes.length)));

    if (bytes[0] === 0x4d && bytes[1] === 0x5a) return { label: 'Windows Executable / DLL (MZ)', extGroup: 'exec' };
    if (bytes[0] === 0x7f && ascii4.slice(1) === 'ELF') return { label: 'Linux ELF Executable', extGroup: 'exec' };
    if (bytes[0] === 0xca && bytes[1] === 0xfe && bytes[2] === 0xba && bytes[3] === 0xbe) return { label: 'Java Class / Mach-O Universal', extGroup: 'exec' };
    if (ascii4 === '%PDF') return { label: 'PDF Document (%PDF)', extGroup: 'pdf' };
    if (bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) return { label: 'ZIP Archive / Office OOXML / APK (PK)', extGroup: 'archive' };
    if (hex(4) === '89504e47') return { label: 'PNG Image', extGroup: 'image' };
    if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return { label: 'JPEG Image', extGroup: 'image' };
    if (ascii4 === 'GIF8') return { label: 'GIF Image', extGroup: 'image' };
    if (ascii8.startsWith('#!')) return { label: 'Unix Script (#! shebang)', extGroup: 'script' };
    if (ascii8.toLowerCase().includes('<html') || ascii8.toLowerCase().includes('<!doc') || ascii8.toLowerCase().includes('<svg')) {
      return { label: 'HTML / XML / SVG Markup', extGroup: 'markup' };
    }
    return { label: 'Plain text or unrecognized binary header', extGroup: null };
  }

  function computeEntropy(bytes) {
    if (!bytes.length) return 0;
    const freq = new Uint32Array(256);
    for (let i = 0; i < bytes.length; i++) freq[bytes[i]]++;
    let entropy = 0;
    for (let i = 0; i < 256; i++) {
      if (freq[i] === 0) continue;
      const p = freq[i] / bytes.length;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  async function inspectFile(file) {
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    const [sha256, sha1] = await Promise.all([
      TLStorage.sha256Hex(bytes),
      TLStorage.sha1Hex(bytes),
    ]);

    const head = bytes.slice(0, 64);
    const sample = bytes.slice(0, 65536);
    const magic = detectMagicSignature(head);
    const entropy = computeEntropy(sample);
    const textSample = new TextDecoder('utf-8', { fatal: false }).decode(sample);

    const nameParts = file.name.toLowerCase().split('.');
    const ext = nameParts.length > 1 ? nameParts[nameParts.length - 1] : '';
    const findings = [];

    if (sha256 === EICAR_SHA256 || textSample.includes(EICAR_STRING)) {
      findings.push({
        severity: 'high',
        title: 'EICAR Anti-Malware Test Signature Detected',
        detail: 'Matches standard EICAR test signature used to verify threat scanners.',
      });
    }

    if (nameParts.length >= 3 && DANGEROUS_EXTENSIONS.has(ext)) {
      findings.push({
        severity: 'high',
        title: 'Double-extension masquerading',
        detail: `Filename "${file.name}" chains extensions ending in .${ext} to disguise an executable/script.`,
      });
    } else if (DANGEROUS_EXTENSIONS.has(ext)) {
      findings.push({
        severity: 'high',
        title: `High-risk executable or macro extension (.${ext})`,
        detail: `Files of type .${ext} can execute arbitrary code or scripts on a host system.`,
      });
    }

    // Extension vs magic bytes spoofing check
    if (magic.extGroup === 'exec' && !['exe', 'dll', 'scr', 'elf', 'bin', 'so', 'class'].includes(ext)) {
      findings.push({
        severity: 'high',
        title: 'File header mismatch (Executable disguised as another type!)',
        detail: `File claims to be ".${ext || 'unknown'}" but binary header is "${magic.label}".`,
      });
    } else if (magic.extGroup === 'markup' && ['pdf', 'png', 'jpg', 'jpeg', 'docx', 'xlsx'].includes(ext)) {
      findings.push({
        severity: 'high',
        title: 'File header mismatch (HTML/Script disguised as document/image)',
        detail: `File claims to be ".${ext}" but starts with HTML/XML/SVG markup.`,
      });
    }

    if (entropy > 7.35 && magic.extGroup !== 'image' && magic.extGroup !== 'archive') {
      findings.push({
        severity: 'medium',
        title: `High Shannon entropy (${entropy.toFixed(2)} / 8.0)`,
        detail: 'High randomness often indicates encrypted, obfuscated, or packed payloads.',
      });
    }

    if (/<script[\s>]|powershell\s+-enc|eval\s*\(|WScript\.Shell|cmd\.exe/i.test(textSample)) {
      findings.push({
        severity: 'high',
        title: 'Suspicious embedded script/command pattern',
        detail: 'Detected potentially dangerous execution pattern inside file content.',
      });
    }

    return {
      sha256,
      sha1,
      size: file.size,
      mime: file.type || 'application/octet-stream',
      magic: magic.label,
      entropy: Number(entropy.toFixed(2)),
      ext,
      findings,
    };
  }

  // ---------- External OSINT Pivot URLs ----------

  function buildExternalLinks(type, value, meta = {}) {
    const links = [];
    if (type === 'url') {
      links.push({ label: 'VirusTotal URL Search', url: `https://www.virustotal.com/gui/search/${encodeURIComponent(value)}` });
      links.push({ label: 'URLhaus (abuse.ch)', url: `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(value)}` });
      if (meta.apex) links.push({ label: 'crt.sh SSL Logs', url: `https://crt.sh/?q=${encodeURIComponent(meta.apex)}` });
    } else if (type === 'domain') {
      links.push({ label: 'VirusTotal Domain', url: `https://www.virustotal.com/gui/domain/${encodeURIComponent(value)}` });
      links.push({ label: 'crt.sh SSL Logs', url: `https://crt.sh/?q=${encodeURIComponent(value)}` });
      links.push({ label: 'URLhaus Domain', url: `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(value)}` });
    } else if (type === 'email') {
      if (meta.apex) {
        links.push({ label: 'VirusTotal Domain', url: `https://www.virustotal.com/gui/domain/${encodeURIComponent(meta.apex)}` });
        links.push({ label: 'MXToolbox Check', url: `https://mxtoolbox.com/SuperTool.aspx?action=mx%3a${encodeURIComponent(meta.apex)}` });
      }
    } else if (type === 'file' && meta.sha256) {
      links.push({ label: 'VirusTotal Hash', url: `https://www.virustotal.com/gui/file/${meta.sha256}` });
      links.push({ label: 'MalwareBazaar', url: `https://bazaar.abuse.ch/sample/${meta.sha256}/` });
      links.push({ label: 'Hybrid Analysis', url: `https://www.hybrid-analysis.com/sample/${meta.sha256}` });
    }

    if (meta.ips && meta.ips.length) {
      links.push({ label: `Shodan (${meta.ips[0]})`, url: `https://www.shodan.io/host/${encodeURIComponent(meta.ips[0])}` });
      links.push({ label: `AbuseIPDB (${meta.ips[0]})`, url: `https://www.abuseipdb.com/check/${encodeURIComponent(meta.ips[0])}` });
    }
    return links;
  }

  // ---------- Unified Threat Collection Pipeline ----------

  async function runThreatCollection({ type, value, file }, settings, onProgress) {
    const reportProgress = (msg) => { if (typeof onProgress === 'function') onProgress(msg); };
    const checks = [];
    let heuristics = [];
    let meta = {};

    if (type === 'file') {
      reportProgress('Computing SHA-256/SHA-1 & inspecting file header...');
      const fileMeta = await inspectFile(file);
      meta = fileMeta;
      heuristics = fileMeta.findings;

      checks.push({
        id: 'file_inspector',
        name: 'Client-Side Binary & Entropy Inspector',
        category: 'Magic Bytes & Structure (Zero-Upload)',
        status: heuristics.some((f) => f.severity === 'high') ? 'flagged' : heuristics.length ? 'warning' : 'clean',
        summary: `Detected header: ${fileMeta.magic} | Entropy: ${fileMeta.entropy}/8.0`,
        details: [
          `SHA-256: ${fileMeta.sha256}`,
          fileMeta.sha1 ? `SHA-1: ${fileMeta.sha1}` : null,
          `Declared MIME: ${fileMeta.mime} | Size: ${fileMeta.size.toLocaleString()} bytes`,
        ].filter(Boolean),
      });

      const isEicar = fileMeta.sha256 === EICAR_SHA256 || heuristics.some((f) => f.title.includes('EICAR'));
      checks.push({
        id: 'local_hash_db',
        name: 'Known Malware & EICAR Hash Database',
        category: 'Cryptographic Hash Match',
        status: isEicar ? 'flagged' : 'clean',
        summary: isEicar
          ? 'Hash/signature matches EICAR standard anti-malware test file!'
          : 'No match in built-in local malicious hash signature set.',
        details: [`Evaluated SHA-256: ${fileMeta.sha256}`],
      });

      if (settings.enableLiveOsint && settings.vtApiKey) {
        reportProgress('Querying VirusTotal API v3 for file hash...');
        const vt = await checkVirusTotal('file', fileMeta.sha256, settings.vtApiKey);
        if (vt) checks.push(vt);
      }

      return {
        checks,
        heuristics,
        meta,
        externalLinks: buildExternalLinks(type, value, meta),
      };
    }

    // URL, Domain, or Email
    let analysis;
    if (type === 'url') analysis = analyzeUrlHeuristics(value);
    else if (type === 'email') analysis = analyzeEmailHeuristics(value);
    else analysis = analyzeDomainHeuristics(value);

    heuristics = analysis.findings;
    const hostname = analysis.hostname;
    const apex = analysis.apex || hostname;
    meta = { hostname, apex, ips: [] };

    checks.push({
      id: 'heuristics',
      name: 'ThreatLens Structural & Phishing Heuristics',
      category: 'Lexical, Homograph & Brand Analysis',
      status: heuristics.some((f) => f.severity === 'high') ? 'flagged' : heuristics.length ? 'warning' : 'clean',
      summary: heuristics.length
        ? `${heuristics.length} structural/behavioral indicator(s) detected.`
        : 'No structural phishing, homograph, or typosquatting indicators found.',
      details: heuristics.map((f) => `[${f.severity.toUpperCase()}] ${f.title}: ${f.detail}`),
    });

    if (!settings.enableLiveOsint) {
      checks.push({
        id: 'live_disabled',
        name: 'Live OSINT Queries',
        category: 'Settings',
        status: 'unavailable',
        summary: 'Live OSINT lookups are disabled in Settings (running offline heuristic mode).',
        details: [],
      });
      return { checks, heuristics, meta, externalLinks: buildExternalLinks(type, value, meta) };
    }

    // If URL host is already an IP literal, skip domain-based DNS/RDAP and check Shodan directly
    if (isIpAddress(hostname)) {
      meta.ips = [hostname];
      reportProgress(`Querying Shodan InternetDB for ${hostname}...`);
      checks.push(await checkShodanInternetDB(hostname));
      return { checks, heuristics, meta, externalLinks: buildExternalLinks(type, value, meta) };
    }

    // Parallel Live OSINT Stage 1: DNS + Security DNS + RDAP + Open-Source Blocklists
    reportProgress(`Querying DNS, Cloudflare Security DNS, RDAP & OSINT feeds for ${hostname}...`);
    const dnsPromise = resolvePublicDns(hostname).catch(() => null);
    const rdapPromise = checkRdapDomain(apex);
    const blocklistPromise = settings.enableBlocklists
      ? checkOpenSourceBlocklists(hostname, apex, type === 'email' || type === 'domain')
      : Promise.resolve([]);

    const dnsData = await dnsPromise;
    const ips = dnsData ? (dnsData.records.A || []).filter((ip) => isIpAddress(ip)) : [];
    meta.ips = ips;

    if (dnsData) {
      meta.dns = dnsData;
      const mx = dnsData.records.MX || [];
      const txt = dnsData.records.TXT || [];
      const hasSpf = txt.some((t) => /v=spf1/i.test(t));
      const hasDmarc = (dnsData.dmarc || []).some((t) => /v=dmarc1/i.test(t));
      meta.emailAuth = { hasMx: mx.length > 0, hasSpf, hasDmarc };

      const dnsDetails = [];
      if (ips.length) dnsDetails.push(`A records: ${ips.join(', ')}`);
      if ((dnsData.records.AAAA || []).length) dnsDetails.push(`AAAA: ${dnsData.records.AAAA.slice(0, 2).join(', ')}`);
      if (mx.length) dnsDetails.push(`MX: ${mx.slice(0, 3).join(', ')}`);
      if ((dnsData.records.NS || []).length) dnsDetails.push(`NS: ${dnsData.records.NS.slice(0, 3).join(', ')}`);
      if (type === 'email' || mx.length > 0) {
        dnsDetails.push(`Email Auth — SPF: ${hasSpf ? 'Present' : 'Missing'} | DMARC: ${hasDmarc ? 'Present' : 'Missing'}`);
      }

      let dnsStatus = 'clean';
      let dnsSummary = `Resolved ${ips.length} IPv4 address(es) via ${dnsData.provider}.`;
      if (dnsData.status === 3) {
        dnsStatus = 'warning';
        dnsSummary = `NXDOMAIN — "${hostname}" does not exist in public DNS.`;
      } else if (type === 'email' && mx.length === 0) {
        dnsStatus = 'flagged';
        dnsSummary = 'No MX records found — domain cannot legitimately receive email replies.';
      } else if (type === 'email' && (!hasSpf || !hasDmarc)) {
        dnsStatus = 'warning';
        dnsSummary = `MX active, but missing ${!hasSpf && !hasDmarc ? 'SPF & DMARC' : !hasSpf ? 'SPF' : 'DMARC'} anti-spoofing record(s).`;
      }

      checks.push({
        id: 'public_dns',
        name: `${dnsData.provider} + Email Auth Audit`,
        category: 'Live DNS, MX, SPF & DMARC',
        status: dnsStatus,
        summary: dnsSummary,
        details: dnsDetails,
      });
    } else {
      checks.push({
        id: 'public_dns',
        name: 'Public DNS-over-HTTPS',
        category: 'Live DNS Resolution',
        status: 'unavailable',
        summary: 'DNS-over-HTTPS query failed or offline.',
        details: [],
      });
    }

    reportProgress('Checking Cloudflare Security DNS & Shodan InternetDB...');
    const secDnsPromise = checkCloudflareSecurityDns(hostname, ips);
    const shodanPromise = ips.length ? checkShodanInternetDB(ips[0]) : Promise.resolve(null);

    const [secDnsCheck, shodanCheck, rdapCheck, blocklistChecks] = await Promise.all([
      secDnsPromise,
      shodanPromise,
      rdapPromise,
      blocklistPromise,
    ]);

    checks.push(secDnsCheck);
    if (shodanCheck) checks.push(shodanCheck);
    checks.push(rdapCheck);
    checks.push(...blocklistChecks);

    if (settings.vtApiKey && (type === 'url' || type === 'domain')) {
      reportProgress('Querying VirusTotal API v3...');
      const vt = await checkVirusTotal(type, type === 'url' ? value : hostname, settings.vtApiKey);
      if (vt) checks.push(vt);
    }

    return {
      checks,
      heuristics,
      meta,
      externalLinks: buildExternalLinks(type, value, meta),
    };
  }

  async function pingSources() {
    const targets = [
      { name: 'Cloudflare DoH', url: 'https://cloudflare-dns.com/dns-query?name=example.com&type=A', headers: { Accept: 'application/dns-json' } },
      { name: 'Cloudflare Security DNS', url: 'https://security.cloudflare-dns.com/dns-query?name=example.com&type=A', headers: { Accept: 'application/dns-json' } },
      { name: 'Google DoH', url: 'https://dns.google/resolve?name=example.com&type=A', headers: {} },
      { name: 'Shodan InternetDB', url: 'https://internetdb.shodan.io/1.1.1.1', headers: {} },
      { name: 'IANA RDAP Bootstrap', url: 'https://data.iana.org/rdap/dns.json', headers: {} },
      { name: 'Disposable Domains (jsDelivr)', url: 'https://cdn.jsdelivr.net/gh/disposable/disposable-email-domains@master/domains.json', headers: {} },
      { name: 'ScamSniffer (GitHub Raw)', url: 'https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json', headers: {} },
      { name: 'BlockList Phishing (GitHub Raw)', url: 'https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt', headers: {} },
    ];

    return Promise.all(
      targets.map(async (t) => {
        const start = performance.now();
        try {
          const res = await fetchWithTimeout(t.url, { headers: t.headers }, 6000);
          const ms = Math.round(performance.now() - start);
          return { name: t.name, ok: res.ok, status: res.status, ms };
        } catch (err) {
          const ms = Math.round(performance.now() - start);
          return { name: t.name, ok: false, status: err.name === 'AbortError' ? 'Timeout' : 'Blocked/Offline', ms };
        }
      })
    );
  }

  return {
    EICAR_STRING,
    runThreatCollection,
    pingSources,
  };
})();
