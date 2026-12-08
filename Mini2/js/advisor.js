// ThreatLens — Risk Scoring, Alert Engine & Actionable Security Advisor

const TLAdvisor = (() => {
  function evaluate({ type, value, osintResult }) {
    const { checks = [], heuristics = [], meta = {} } = osintResult;
    let score = 0;
    const triggers = [];
    const adviceSet = new Set();

    // 1. Score OSINT database check results
    for (const chk of checks) {
      if (chk.id === 'heuristics' || chk.id === 'file_inspector') continue;

      if (chk.status === 'flagged') {
        if (chk.id === 'cf_security_dns' || chk.id === 'scamsniffer' || chk.id === 'blocklist_phishing' || chk.id === 'virustotal') {
          score += 55;
          triggers.push(`${chk.name}: ${chk.summary}`);
        } else if (chk.id === 'local_hash_db') {
          score += 75;
          triggers.push(chk.summary);
        } else if (chk.id === 'disposable_domains') {
          score += 35;
          triggers.push(chk.summary);
        } else if (chk.id === 'rdap') {
          score += 30;
          triggers.push(chk.summary);
        } else if (chk.id === 'shodan_internetdb') {
          score += 30;
          triggers.push(chk.summary);
        } else if (chk.id === 'public_dns') {
          score += 35;
          triggers.push(chk.summary);
        } else {
          score += 25;
          triggers.push(chk.summary);
        }
      } else if (chk.status === 'warning') {
        score += 18;
        triggers.push(`${chk.name}: ${chk.summary}`);
      }
    }

    // 2. Score structural / binary heuristics
    for (const h of heuristics) {
      if (h.severity === 'high') {
        score += 32;
        triggers.push(h.title);
      } else if (h.severity === 'medium') {
        score += 15;
        triggers.push(h.title);
      } else {
        score += 6;
        triggers.push(h.title);
      }
    }

    score = Math.min(100, Math.max(0, score));

    let verdict = 'safe';
    let verdictLabel = 'Low Risk — No Active Threats Found';
    if (score >= 55) {
      verdict = 'high';
      verdictLabel = 'High Risk — Security Alert';
    } else if (score >= 25) {
      verdict = 'caution';
      verdictLabel = 'Suspicious — Caution Advised';
    }

    // 3. Build tailored, human-friendly security advice
    const byId = Object.fromEntries(checks.map((c) => [c.id, c]));

    if (type === 'url') {
      if (verdict === 'high') {
        adviceSet.add('Do NOT open this URL, download anything from it, or enter any passwords, OTPs, or card details.');
      } else if (verdict === 'caution') {
        adviceSet.add('Avoid signing in or entering sensitive data on this link until you verify the destination independently.');
      }
      if (byId.cf_security_dns?.status === 'flagged' || byId.scamsniffer?.status === 'flagged' || byId.blocklist_phishing?.status === 'flagged') {
        adviceSet.add('This URL/domain matched active open-source threat intelligence blocklists — block it in your browser/firewall and report the message as phishing.');
      }
      if (heuristics.some((h) => h.title.includes('impersonation') || h.title.includes('homograph'))) {
        adviceSet.add('Brand lookalike detected: navigate directly by typing the official website address or using your saved bookmarks instead.');
      }
      if (heuristics.some((h) => h.title.includes('HTTP protocol'))) {
        adviceSet.add('Connection uses unencrypted HTTP — never submit credentials or personal information over HTTP.');
      }
      if (heuristics.some((h) => h.title.includes('shortener'))) {
        adviceSet.add('Expand shortened links in a preview tool before visiting so you know the final landing domain.');
      }
    } else if (type === 'domain') {
      if (verdict === 'high') {
        adviceSet.add('Treat this domain as hostile — block outbound traffic, avoid trusting emails from it, and do not authenticate against it.');
      } else if (verdict === 'caution') {
        adviceSet.add('Exercise caution before trusting this domain for logins, payments, or file downloads.');
      }
      if (byId.rdap?.status === 'flagged' || byId.rdap?.status === 'warning') {
        adviceSet.add('The domain was registered very recently — newly registered domains are heavily used for short-lived phishing campaigns.');
      }
      if (byId.shodan_internetdb?.status === 'flagged' || byId.shodan_internetdb?.status === 'warning') {
        adviceSet.add('The hosting IP exposes sensitive ports or known CVEs in Shodan InternetDB. If you own this server, patch vulnerable services and restrict exposed admin ports.');
      }
    } else if (type === 'email') {
      if (byId.disposable_domains?.status === 'flagged') {
        adviceSet.add('This address uses a disposable/burner email provider — reject it for trusted accounts or treat unsolicited messages from it as high risk.');
      }
      if (meta.emailAuth && !meta.emailAuth.hasMx) {
        adviceSet.add('Domain has no MX records — it cannot receive standard email replies, which is typical of fake or spoofed sender addresses.');
      } else if (meta.emailAuth && (!meta.emailAuth.hasSpf || !meta.emailAuth.hasDmarc)) {
        adviceSet.add('Sender domain lacks complete SPF/DMARC anti-spoofing records — attackers can forge this sender address easily. Verify any urgent request via phone or official portal.');
      }
      if (verdict !== 'safe') {
        adviceSet.add('Do not click links, open attachments, or approve wire/password requests from this sender without out-of-band confirmation.');
      }
    } else if (type === 'file') {
      if (byId.local_hash_db?.status === 'flagged') {
        adviceSet.add('Known test/malicious signature matched! Keep the file quarantined and do not execute it outside an isolated sandbox.');
      }
      if (heuristics.some((h) => h.title.includes('header mismatch') || h.title.includes('Double-extension'))) {
        adviceSet.add('CRITICAL: This file disguises its real binary format behind a misleading filename/extension. Delete or quarantine it immediately.');
      }
      if (heuristics.some((h) => h.title.includes('High-risk executable'))) {
        adviceSet.add('Executable/script files can take full control of your device. Only run if obtained from a verified publisher and scanned by endpoint AV.');
      }
      if (meta.sha256) {
        adviceSet.add('Use the VirusTotal or MalwareBazaar hash links below to cross-check this file SHA-256 across 70+ cloud antivirus engines without uploading the file.');
      }
    }

    if (adviceSet.size === 0) {
      adviceSet.add('No active threat indicators were triggered across the checked open-source databases.');
      adviceSet.add('Keep standard precautions active: verify context before sharing credentials, MFA codes, or executing downloaded files.');
    }

    // 4. Alert headline & message
    let alertHeadline = 'No threat alerts triggered across checked open-source databases.';
    if (verdict === 'high') {
      alertHeadline = `ALERT: High-risk indicators detected (${triggers.slice(0, 2).join('; ') || 'multiple threat signals'}).`;
    } else if (verdict === 'caution') {
      alertHeadline = `CAUTION: Suspicious signals found (${triggers.slice(0, 2).join('; ') || 'review findings below'}).`;
    }

    return {
      score,
      verdict,
      verdictLabel,
      alertHeadline,
      triggers,
      advice: Array.from(adviceSet),
    };
  }

  return { evaluate };
})();
