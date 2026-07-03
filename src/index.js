// CyberGuard API — Cybersecurity Scanning Worker
// All endpoints return realistic demo data except /api/headers which performs live analysis.

export default {
  async fetch(request, env, ctx) {
    // Handle CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    let response;
    try {
      if (path === '/health') {
        response = success({ status: 'ok', service: 'cyberguard-api', version: '1.0.0' });
      } else if (path === '/api/scan') {
        response = handleScan(url);
      } else if (path === '/api/threats') {
        response = handleThreats();
      } else if (path === '/api/reputation') {
        response = handleReputation(url);
      } else if (path === '/api/ssl') {
        response = handleSSL(url);
      } else if (path === '/api/headers') {
        response = await handleHeaders(url);
      } else if (path === '/api/whois') {
        response = handleWhois(url);
      } else if (path === '/api/dns') {
        response = handleDNS(url);
      } else if (path === '/api/blacklist') {
        response = handleBlacklist(url);
      } else {
        response = error('NOT_FOUND', `Endpoint ${path} not found`, 404);
      }
    } catch (err) {
      response = error('INTERNAL_ERROR', err.message || 'Internal server error', 500);
    }

    // Attach security + CORS headers to every response
    const headers = response.headers;
    for (const [k, v] of Object.entries(securityHeaders())) {
      headers.set(k, v);
    }
    for (const [k, v] of Object.entries(corsHeaders())) {
      headers.set(k, v);
    }
    return response;
  },
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function success(data, status = 200) {
  return new Response(JSON.stringify({ success: true, data }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function error(code, message, status = 400) {
  return new Response(JSON.stringify({ success: false, error: { code, message } }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function securityHeaders() {
  return {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Strict-Transport-Security': 'max-age=31536000',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
  };
}

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  };
}

/** Simple deterministic hash so demo data varies by input. */
function simpleHash(str) {
  let h = 0;
  for (let i = 0; i < str.length; i++) {
    h = ((h << 5) - h + str.charCodeAt(i)) | 0;
  }
  return Math.abs(h);
}

/** Return a number in [min, max] seeded by the hash. */
function seeded(hash, min, max) {
  return min + (hash % (max - min + 1));
}

/** ISO timestamp N days ago. */
function daysAgo(n) {
  return new Date(Date.now() - n * 86400000).toISOString();
}

// ---------------------------------------------------------------------------
// Endpoint handlers
// ---------------------------------------------------------------------------

function handleScan(url) {
  const target = url.searchParams.get('url');
  if (!target) return error('MISSING_PARAM', 'Query parameter "url" is required');

  const h = simpleHash(target);
  const threatScore = seeded(h, 0, 100);
  const categories = ['clean', 'phishing', 'malware', 'spam', 'adware', 'cryptominer'];
  const category = categories[h % categories.length];
  const verdict = threatScore < 30 ? 'safe' : threatScore < 70 ? 'suspicious' : 'unsafe';

  return success({
    url: target,
    scan: {
      threatScore,
      category,
      verdict,
      details: {
        phishing: seeded(h + 1, 0, 100),
        malware: seeded(h + 2, 0, 100),
        spam: seeded(h + 3, 0, 100),
      },
      engine: 'CyberGuard Threat Engine v2.4',
    },
    scannedAt: new Date().toISOString(),
  });
}

function handleThreats() {
  const types = ['phishing', 'malware', 'ransomware', 'ddos', 'credential_stuffing'];
  const severities = ['critical', 'high', 'medium', 'low', 'info'];
  const sources = [
    'mail.evil-phish.example',
    'download.mal-payload.example',
    'ransom.lockbit-clone.example',
    'botnet-c2.example.net',
    'bruteforce.creds.example',
  ];

  const threats = types.map((type, i) => ({
    id: `THR-2026-${String(1000 + i).padStart(4, '0')}`,
    type,
    severity: severities[i],
    source: sources[i],
    description: `Detected ${type} activity from ${sources[i]}`,
    firstSeen: daysAgo(5 - i),
    lastSeen: daysAgo(i === 0 ? 0 : i),
    status: i < 2 ? 'active' : 'mitigated',
  }));

  return success({ count: threats.length, threats });
}

function handleReputation(url) {
  const domain = url.searchParams.get('domain');
  if (!domain) return error('MISSING_PARAM', 'Query parameter "domain" is required');

  const h = simpleHash(domain);
  const score = seeded(h, 0, 100);
  const cats = ['business', 'technology', 'education', 'news', 'entertainment', 'unknown'];

  return success({
    domain,
    reputation: {
      score,
      verdict: score >= 70 ? 'trusted' : score >= 40 ? 'neutral' : 'suspicious',
      categories: [cats[h % cats.length], cats[(h + 1) % cats.length]],
      domainAge: `${seeded(h, 1, 25)} years`,
      registrar: ['Namecheap', 'GoDaddy', 'Cloudflare', 'Google Domains', 'Route53'][h % 5],
      popularity: {
        globalRank: seeded(h, 100, 999999),
        countryRank: seeded(h + 7, 10, 99999),
      },
    },
    checkedAt: new Date().toISOString(),
  });
}

function handleSSL(url) {
  const domain = url.searchParams.get('domain');
  if (!domain) return error('MISSING_PARAM', 'Query parameter "domain" is required');

  const h = simpleHash(domain);
  const grades = ['A+', 'A', 'A', 'B', 'B', 'C', 'D', 'F'];
  const issuers = [
    "Let's Encrypt Authority X3",
    'DigiCert SHA2 Extended Validation',
    'Cloudflare Inc ECC CA-3',
    'Amazon RSA 2048 M02',
    'Google Trust Services',
  ];

  const validFrom = new Date(Date.now() - seeded(h, 30, 365) * 86400000);
  const validTo = new Date(validFrom.getTime() + 365 * 86400000);

  return success({
    domain,
    ssl: {
      valid: true,
      grade: grades[h % grades.length],
      issuer: issuers[h % issuers.length],
      protocol: 'TLSv1.3',
      cipher: 'TLS_AES_256_GCM_SHA384',
      keySize: 2048,
      signatureAlgorithm: 'SHA256withRSA',
      validFrom: validFrom.toISOString(),
      validTo: validTo.toISOString(),
      daysRemaining: Math.ceil((validTo - Date.now()) / 86400000),
      serialNumber: h.toString(16).padStart(32, '0').toUpperCase(),
      subjectAlternativeNames: [domain, `www.${domain}`],
    },
    checkedAt: new Date().toISOString(),
  });
}

async function handleHeaders(url) {
  const target = url.searchParams.get('url');
  if (!target) return error('MISSING_PARAM', 'Query parameter "url" is required');

  let targetUrl;
  try {
    targetUrl = new URL(target);
  } catch {
    return error('INVALID_URL', 'The provided URL is not valid');
  }

  let resp;
  try {
    resp = await fetch(targetUrl.toString(), {
      method: 'GET',
      headers: { 'User-Agent': 'CyberGuard-Scanner/1.0' },
      redirect: 'follow',
    });
  } catch (err) {
    return error('FETCH_FAILED', `Could not reach ${target}: ${err.message}`);
  }

  const secHeaders = [
    { name: 'X-Frame-Options', key: 'x-frame-options', recommended: 'DENY or SAMEORIGIN' },
    { name: 'Content-Security-Policy', key: 'content-security-policy', recommended: 'Strict CSP policy' },
    { name: 'Strict-Transport-Security', key: 'strict-transport-security', recommended: 'max-age=31536000; includeSubDomains' },
    { name: 'X-Content-Type-Options', key: 'x-content-type-options', recommended: 'nosniff' },
    { name: 'Referrer-Policy', key: 'referrer-policy', recommended: 'strict-origin-when-cross-origin' },
    { name: 'Permissions-Policy', key: 'permissions-policy', recommended: 'Restrict browser features' },
    { name: 'X-XSS-Protection', key: 'x-xss-protection', recommended: '0 (rely on CSP instead)' },
    { name: 'Cross-Origin-Opener-Policy', key: 'cross-origin-opener-policy', recommended: 'same-origin' },
    { name: 'Cross-Origin-Resource-Policy', key: 'cross-origin-resource-policy', recommended: 'same-origin' },
    { name: 'Cross-Origin-Embedder-Policy', key: 'cross-origin-embedder-policy', recommended: 'require-corp' },
  ];

  let present = 0;
  const analysis = secHeaders.map((sh) => {
    const value = resp.headers.get(sh.key);
    if (value) present++;
    return {
      header: sh.name,
      present: !!value,
      value: value || null,
      recommended: sh.recommended,
    };
  });

  const pct = Math.round((present / secHeaders.length) * 100);
  const grade = pct >= 90 ? 'A' : pct >= 70 ? 'B' : pct >= 50 ? 'C' : pct >= 30 ? 'D' : 'F';

  return success({
    url: target,
    statusCode: resp.status,
    headers: {
      grade,
      score: pct,
      presentCount: present,
      totalChecked: secHeaders.length,
      analysis,
    },
    server: resp.headers.get('server') || 'unknown',
    checkedAt: new Date().toISOString(),
  });
}

function handleWhois(url) {
  const domain = url.searchParams.get('domain');
  if (!domain) return error('MISSING_PARAM', 'Query parameter "domain" is required');

  const h = simpleHash(domain);
  const registrars = ['Namecheap, Inc.', 'GoDaddy.com, LLC', 'Cloudflare, Inc.', 'Amazon Registrar, Inc.', 'Google LLC'];
  const created = new Date(Date.now() - seeded(h, 365, 9000) * 86400000);
  const expires = new Date(created.getTime() + seeded(h + 4, 1, 10) * 365 * 86400000);
  const updated = new Date(Date.now() - seeded(h + 5, 1, 180) * 86400000);

  return success({
    domain,
    whois: {
      registrar: registrars[h % registrars.length],
      registrarUrl: `https://www.${registrars[h % registrars.length].toLowerCase().replace(/[^a-z]/g, '')}.com`,
      createdDate: created.toISOString().split('T')[0],
      expiresDate: expires.toISOString().split('T')[0],
      updatedDate: updated.toISOString().split('T')[0],
      status: ['clientTransferProhibited', 'clientDeleteProhibited'],
      nameservers: [
        `ns1.${['cloudflare.com', 'awsdns-01.org', 'googledomains.com', 'registrar-servers.com'][h % 4]}`,
        `ns2.${['cloudflare.com', 'awsdns-01.org', 'googledomains.com', 'registrar-servers.com'][h % 4]}`,
      ],
      dnssec: h % 3 === 0 ? 'signed' : 'unsigned',
    },
    checkedAt: new Date().toISOString(),
  });
}

function handleDNS(url) {
  const domain = url.searchParams.get('domain');
  if (!domain) return error('MISSING_PARAM', 'Query parameter "domain" is required');

  const h = simpleHash(domain);

  return success({
    domain,
    records: {
      A: [
        { value: `${seeded(h, 1, 255)}.${seeded(h + 1, 0, 255)}.${seeded(h + 2, 0, 255)}.${seeded(h + 3, 1, 254)}`, ttl: 300 },
        { value: `${seeded(h + 10, 1, 255)}.${seeded(h + 11, 0, 255)}.${seeded(h + 12, 0, 255)}.${seeded(h + 13, 1, 254)}`, ttl: 300 },
      ],
      AAAA: [
        { value: `2606:4700:${h.toString(16).slice(0, 4)}::${seeded(h, 1, 9999).toString(16)}`, ttl: 300 },
      ],
      MX: [
        { value: `mx1.${domain}`, priority: 10, ttl: 3600 },
        { value: `mx2.${domain}`, priority: 20, ttl: 3600 },
      ],
      NS: [
        { value: `ns1.${['cloudflare.com', 'awsdns-01.org', 'googledomains.com'][h % 3]}`, ttl: 86400 },
        { value: `ns2.${['cloudflare.com', 'awsdns-01.org', 'googledomains.com'][h % 3]}`, ttl: 86400 },
      ],
      TXT: [
        { value: `v=spf1 include:_spf.google.com ~all`, ttl: 3600 },
        { value: `google-site-verification=${h.toString(36)}`, ttl: 3600 },
      ],
    },
    recordCount: 9,
    checkedAt: new Date().toISOString(),
  });
}

function handleBlacklist(url) {
  const ip = url.searchParams.get('ip');
  if (!ip) return error('MISSING_PARAM', 'Query parameter "ip" is required');

  const h = simpleHash(ip);
  const lists = [
    { name: 'Spamhaus SBL', provider: 'spamhaus.org' },
    { name: 'Spamhaus XBL', provider: 'spamhaus.org' },
    { name: 'Barracuda BRBL', provider: 'barracudacentral.org' },
    { name: 'SpamCop', provider: 'spamcop.net' },
    { name: 'SORBS DNSBL', provider: 'sorbs.net' },
    { name: 'CBL Abuseat', provider: 'abuseat.org' },
    { name: 'UCEPROTECT L1', provider: 'uceprotect.net' },
    { name: 'Invaluement', provider: 'invaluement.com' },
  ];

  const results = lists.map((list, i) => ({
    name: list.name,
    provider: list.provider,
    listed: (h + i) % 5 === 0,
    lastChecked: new Date().toISOString(),
  }));

  const listedCount = results.filter((r) => r.listed).length;

  return success({
    ip,
    blacklist: {
      status: listedCount === 0 ? 'clean' : listedCount <= 2 ? 'low_risk' : 'high_risk',
      listedOn: listedCount,
      totalChecked: results.length,
      results,
    },
    checkedAt: new Date().toISOString(),
  });
}
