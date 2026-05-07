const express = require('express');
const cors = require('cors');
const net = require('net');
const dns = require('dns').promises;
const { exec } = require('child_process');
const fetch = (...args) => import('node-fetch').then(({default: f}) => f(...args));
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const ABUSE_KEY = '1a2379c7faf2a195f7d7931580b19836e173aa022c1eebbae894801ac57d459efa53c2d677f1c58e';
const VT_KEY = '60e965c56c96871c6525bf7eef1fba6c077679e43f3f5991dfd8329737b3c1ee';
const INTELX_KEY = '28057585-6809-432e-a93c-3714a067073e';
const INTELX_BASE = 'https://free.intelx.io';

// ─── GEO IP (multi-sources croisées) ─────────────────────
app.get('/api/geo/:query', async (req, res) => {
  const q = req.params.query;
  try {
    const [r1, r2, r3] = await Promise.allSettled([
      fetch(`http://ip-api.com/json/${q}?fields=66842623`).then(r => r.json()),
      fetch(`https://ipwho.is/${q}`).then(r => r.json()),
      fetch(`https://ipinfo.io/${q}/json`).then(r => r.json()),
    ]);
    const a = r1.value || {};
    const b = r2.value || {};
    const c = r3.value || {};
    // Merge les 3 sources, priorité ip-api
    const result = {
      query: a.query || b.ip || c.ip || q,
      country: a.country || b.country || c.country || 'N/A',
      countryCode: a.countryCode || b.country_code || c.country || 'N/A',
      regionName: a.regionName || b.region || c.region || 'N/A',
      city: a.city || b.city || c.city || 'N/A',
      zip: a.zip || b.postal || c.postal || 'N/A',
      lat: a.lat || b.latitude || (c.loc ? parseFloat(c.loc.split(',')[0]) : 0),
      lon: a.lon || b.longitude || (c.loc ? parseFloat(c.loc.split(',')[1]) : 0),
      isp: a.isp || b.connection?.isp || c.org || 'N/A',
      org: a.org || b.connection?.org || c.org || 'N/A',
      as: a.as || `AS${b.connection?.asn}` || c.org || 'N/A',
      timezone: a.timezone || b.timezone?.id || c.timezone || 'N/A',
      // Sources extra
      currency: b.currency?.name || 'N/A',
      calling_code: b.calling_code || 'N/A',
      ipv6: b.type === 'IPv6' || q.includes(':'),
      // Hostname ipinfo
      hostname: c.hostname || 'N/A',
    };
    console.log('[GEO] OK for', q, '-', result.city, result.country);
    res.json(result);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ─── WHOIS via RDAP ───────────────────────────────────────
app.get('/api/whois/:query', async (req, res) => {
  const q = req.params.query;
  const isIp = /^\d+\.\d+\.\d+\.\d+$/.test(q);
  try {
    let result = {};
    if (isIp) {
      const r = await fetch(`https://rdap.arin.net/registry/ip/${q}`, { headers: { 'Accept': 'application/json' } });
      const d = await r.json();
      result = {
        domain: q, netname: d.name || 'N/A',
        orgname: d.entities?.[0]?.vcardArray?.[1]?.find(x => x[0] === 'fn')?.[3] || 'N/A',
        netrange: d.startAddress && d.endAddress ? `${d.startAddress} — ${d.endAddress}` : 'N/A',
        cidr: Array.isArray(d.cidr0_cidrs) ? d.cidr0_cidrs.map(c => `${c.v4prefix}/${c.length}`).join(', ') : 'N/A',
        country: d.country || 'N/A', registrar: 'ARIN',
        status: Array.isArray(d.status) ? d.status.join(', ') : d.status || 'N/A',
        creation_date: d.events?.find(e => e.eventAction === 'registration')?.eventDate?.slice(0, 10) || 'N/A',
        updated_date: d.events?.find(e => e.eventAction === 'last changed')?.eventDate?.slice(0, 10) || 'N/A',
      };
    } else {
      const tld = q.split('.').pop().toLowerCase();
      let rdapBase = 'https://rdap.org/domain/';
      try {
        const bootstrap = await fetch('https://data.iana.org/rdap/dns.json').then(r => r.json());
        for (const [tlds, urls] of bootstrap.services || []) {
          if (tlds.includes(tld) && urls.length) { rdapBase = urls[0] + 'domain/'; break; }
        }
      } catch(e) {}
      const r = await fetch(`${rdapBase}${q}`, { headers: { 'Accept': 'application/json' } });
      const d = await r.json();
      result = {
        domain: d.ldhName || q,
        registrar: d.entities?.find(e => (e.roles||[]).includes('registrar'))?.vcardArray?.[1]?.find(x => x[0] === 'fn')?.[3] || 'N/A',
        creation_date: d.events?.find(e => e.eventAction === 'registration')?.eventDate?.slice(0, 10) || 'N/A',
        expiration_date: d.events?.find(e => e.eventAction === 'expiration')?.eventDate?.slice(0, 10) || 'N/A',
        updated_date: d.events?.find(e => e.eventAction === 'last changed')?.eventDate?.slice(0, 10) || 'N/A',
        name_servers: (d.nameservers || []).map(ns => ns.ldhName || '').filter(Boolean),
        status: Array.isArray(d.status) ? d.status : [d.status || 'N/A'],
        dnssec: d.secureDNS?.delegationSigned ? 'SIGNED' : 'UNSIGNED',
      };
    }
    console.log('[WHOIS] OK for', q);
    res.json(result);
  } catch(e) {
    console.log('[WHOIS] Error:', e.message);
    try {
      const r = await fetch(`https://whoisjson.com/api/v1/whois?domain=${encodeURIComponent(q)}`);
      res.json(await r.json());
    } catch(e2) { res.status(500).json({ error: e.message }); }
  }
});

// ─── DNS RECORDS ──────────────────────────────────────────
app.get('/api/dns/:query', async (req, res) => {
  const q = req.params.query;
  dns.setServers(['8.8.8.8', '8.8.4.4', '1.1.1.1']);
  const results = {};
  await Promise.allSettled(['A','AAAA','MX','TXT','NS','CNAME'].map(async t => {
    try {
      const fns = { A: () => dns.resolve4(q), AAAA: () => dns.resolve6(q), MX: () => dns.resolveMx(q), TXT: () => dns.resolveTxt(q), NS: () => dns.resolveNs(q), CNAME: () => dns.resolveCname(q) };
      results[t] = await fns[t]();
    } catch { results[t] = []; }
  }));
  res.json(results);
});

// ─── REVERSE DNS ──────────────────────────────────────────
app.get('/api/rdns/:ip', async (req, res) => {
  try {
    dns.setServers(['8.8.8.8', '8.8.4.4']);
    const hostnames = await dns.reverse(req.params.ip);
    res.json({ hostnames });
  } catch(e) { res.json({ hostnames: [] }); }
});

// ─── PORT SCAN ────────────────────────────────────────────
const COMMON_PORTS = [21,22,23,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443,8888,9200,27017];
const PORT_NAMES = {21:'FTP',22:'SSH',23:'TELNET',25:'SMTP',53:'DNS',80:'HTTP',110:'POP3',143:'IMAP',443:'HTTPS',445:'SMB',3306:'MYSQL',3389:'RDP',5432:'POSTGRES',6379:'REDIS',8080:'HTTP-ALT',8443:'HTTPS-ALT',8888:'HTTP-ALT2',9200:'ELASTICSEARCH',27017:'MONGODB'};

function scanPort(host, port, timeout = 2000) {
  return new Promise(resolve => {
    const sock = new net.Socket();
    let status = 'closed';
    sock.setTimeout(timeout);
    sock.on('connect', () => { status = 'open'; sock.destroy(); });
    sock.on('timeout', () => { status = 'filtered'; sock.destroy(); });
    sock.on('error', e => { status = e.code === 'ECONNREFUSED' ? 'closed' : 'filtered'; });
    sock.on('close', () => resolve({ port, name: PORT_NAMES[port] || 'UNKNOWN', status }));
    sock.connect(port, host);
  });
}

app.get('/api/ports/:host', async (req, res) => {
  try {
    const results = await Promise.all(COMMON_PORTS.map(p => scanPort(req.params.host, p)));
    console.log('[PORTS] Done — open:', results.filter(r => r.status === 'open').length);
    res.json(results);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ─── PING ─────────────────────────────────────────────────
app.get('/api/ping/:host', (req, res) => {
  const host = req.params.host;
  const isWin = process.platform === 'win32';
  const cmd = isWin ? `ping -n 4 ${host}` : `ping -c 4 ${host}`;
  exec(cmd, { timeout: 15000 }, (err, stdout) => {
    const times = [];
    const matches = stdout.matchAll(/time[=<]([\d.]+)\s*ms/gi);
    for (const m of matches) times.push(parseFloat(m[1]));
    const avg = times.length ? (times.reduce((a,b) => a+b, 0) / times.length).toFixed(2) : null;
    const min = times.length ? Math.min(...times).toFixed(2) : null;
    const max = times.length ? Math.max(...times).toFixed(2) : null;
    // Detect packet loss
    const lossMatch = stdout.match(/(\d+)%\s*(packet\s+)?loss/i);
    const loss = lossMatch ? parseInt(lossMatch[1]) : (times.length === 0 ? 100 : 0);
    console.log('[PING]', host, '- avg:', avg, 'ms, loss:', loss+'%');
    res.json({ host, times, avg, min, max, loss, reachable: times.length > 0 });
  });
});

// ─── TRACEROUTE ───────────────────────────────────────────
app.get('/api/traceroute/:host', (req, res) => {
  const host = req.params.host;
  const isWin = process.platform === 'win32';
  const cmd = isWin ? `tracert -h 15 -w 1000 ${host}` : `traceroute -m 15 -w 2 ${host}`;
  exec(cmd, { timeout: 40000 }, (err, stdout) => {
    const hops = [];
    (stdout || '').split('\n').forEach(line => {
      const hopNum = line.match(/^\s*(\d+)/);
      const ipMatch = line.match(/\(?([\d]{1,3}\.[\d]{1,3}\.[\d]{1,3}\.[\d]{1,3})\)?/);
      const msMatch = line.match(/([\d.]+)\s*ms/);
      if (hopNum && parseInt(hopNum[1]) > 0) {
        hops.push({ hop: parseInt(hopNum[1]), ip: ipMatch ? ipMatch[1] : '*', ms: msMatch ? msMatch[1] + 'ms' : '*' });
      }
    });
    res.json(hops.slice(0, 15));
  });
});

// ─── HTTP HEADERS + CDN DETECTION ────────────────────────
app.get('/api/headers/:host', async (req, res) => {
  const host = req.params.host.replace(/^https?:\/\//, '');
  const CDN_SIGNATURES = {
    'Cloudflare': ['cf-ray','cf-cache-status','__cfduid','cloudflare'],
    'Akamai': ['x-akamai','akamai-origin-hop','x-check-cacheable'],
    'Fastly': ['x-fastly','fastly-restarts','x-served-by'],
    'CloudFront': ['x-amz-cf-id','x-amz-cf-pop','via'],
    'Incapsula': ['x-iinfo','x-cdn'],
    'Sucuri': ['x-sucuri-id','x-sucuri-cache'],
    'BunnyCDN': ['cdn-pullzone','cdn-uid'],
    'KeyCDN': ['x-edge-location'],
  };
  try {
    const r = await fetch(`https://${host}`, {
      method: 'HEAD', redirect: 'follow',
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; CryptX/1.0)' },
      signal: AbortSignal.timeout(8000)
    });
    const headers = {};
    r.headers.forEach((v, k) => { headers[k] = v; });
    // CDN detection
    let cdn = 'None';
    const headerStr = JSON.stringify(headers).toLowerCase();
    for (const [name, sigs] of Object.entries(CDN_SIGNATURES)) {
      if (sigs.some(s => headerStr.includes(s.toLowerCase()))) { cdn = name; break; }
    }
    // Tech detection from headers
    const techs = [];
    if (headers['x-powered-by']) techs.push(headers['x-powered-by']);
    if (headers['server']) techs.push(headers['server']);
    if (headers['x-aspnet-version']) techs.push('ASP.NET ' + headers['x-aspnet-version']);
    if (headers['x-drupal-cache']) techs.push('Drupal');
    if (headers['x-wordpress']) techs.push('WordPress');
    console.log('[HEADERS] OK for', host, '- CDN:', cdn);
    res.json({ headers, cdn, techs, status: r.status, url: r.url });
  } catch(e) {
    // Fallback HTTP
    try {
      const r = await fetch(`http://${host}`, {
        method: 'HEAD', redirect: 'follow',
        headers: { 'User-Agent': 'Mozilla/5.0 (compatible; CryptX/1.0)' },
        signal: AbortSignal.timeout(8000)
      });
      const headers = {};
      r.headers.forEach((v, k) => { headers[k] = v; });
      let cdn = 'None';
      const headerStr = JSON.stringify(headers).toLowerCase();
      for (const [name, sigs] of Object.entries(CDN_SIGNATURES)) {
        if (sigs.some(s => headerStr.includes(s.toLowerCase()))) { cdn = name; break; }
      }
      const techs = [];
      if (headers['x-powered-by']) techs.push(headers['x-powered-by']);
      if (headers['server']) techs.push(headers['server']);
      res.json({ headers, cdn, techs, status: r.status, url: r.url });
    } catch(e2) { res.status(500).json({ error: e.message }); }
  }
});

// ─── VIRUSTOTAL ───────────────────────────────────────────
app.get('/api/virustotal/:query', async (req, res) => {
  const q = req.params.query;
  const isIp = /^\d+\.\d+\.\d+\.\d+$/.test(q);
  const endpoint = isIp ? `ip_addresses/${q}` : `domains/${q}`;
  try {
    const r = await fetch(`https://www.virustotal.com/api/v3/${endpoint}`, {
      headers: { 'x-apikey': VT_KEY }
    });
    const data = await r.json();
    const attrs = data.data?.attributes || {};
    const stats = attrs.last_analysis_stats || {};
    const result = {
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0,
      harmless: stats.harmless || 0,
      undetected: stats.undetected || 0,
      total: Object.values(stats).reduce((a,b) => a+b, 0),
      reputation: attrs.reputation || 0,
      country: attrs.country || 'N/A',
      asn: attrs.asn || 'N/A',
      as_owner: attrs.as_owner || 'N/A',
      network: attrs.network || 'N/A',
      last_analysis_date: attrs.last_analysis_date ? new Date(attrs.last_analysis_date * 1000).toISOString().slice(0,10) : 'N/A',
      categories: attrs.categories ? Object.values(attrs.categories).slice(0,5) : [],
    };
    console.log('[VT] OK for', q, '- malicious:', result.malicious);
    res.json(result);
  } catch(e) {
    console.log('[VT] Error:', e.message);
    res.status(500).json({ error: e.message });
  }
});

// ─── TOR EXIT NODES ───────────────────────────────────────
app.get('/api/tor/:ip', async (req, res) => {
  try {
    const r = await fetch('https://check.torproject.org/torbulkexitlist');
    const text = await r.text();
    const exits = text.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
    const isTor = exits.includes(req.params.ip);
    console.log('[TOR] Check for', req.params.ip, '-', isTor ? 'TOR EXIT' : 'not tor');
    res.json({ ip: req.params.ip, isTor, exitNodes: exits.length });
  } catch(e) { res.json({ ip: req.params.ip, isTor: false, error: e.message }); }
});

// ─── VPN DETECTION ────────────────────────────────────────
app.get('/api/vpn/:ip', async (req, res) => {
  try {
    // ipapi.is a une détection VPN gratuite
    const r = await fetch(`https://ipapi.is/json/?ip=${req.params.ip}`);
    const data = await r.json();
    const result = {
      isVpn: data.is_vpn || false,
      isProxy: data.is_proxy || false,
      isTor: data.is_tor || false,
      isHosting: data.is_datacenter || false,
      vpnName: data.company?.name || 'N/A',
      type: data.is_vpn ? 'VPN' : data.is_proxy ? 'PROXY' : data.is_tor ? 'TOR' : data.is_datacenter ? 'DATACENTER' : 'RESIDENTIAL',
    };
    console.log('[VPN] Check for', req.params.ip, '-', result.type);
    res.json(result);
  } catch(e) { res.json({ isVpn: false, isProxy: false, isTor: false, error: e.message }); }
});

// ─── BLACKLIST CHECK (Spamhaus + SORBS) ───────────────────
app.get('/api/blacklist/:ip', async (req, res) => {
  const ip = req.params.ip;
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return res.json({ listed: [], clean: true });
  // Reverse IP pour DNSBL
  const reversed = ip.split('.').reverse().join('.');
  const dnsbl = [
    { name: 'Spamhaus ZEN', host: `${reversed}.zen.spamhaus.org` },
    { name: 'Spamhaus SBL', host: `${reversed}.sbl.spamhaus.org` },
    { name: 'SORBS SPAM', host: `${reversed}.spam.dnsbl.sorbs.net` },
    { name: 'SORBS HTTP', host: `${reversed}.http.dnsbl.sorbs.net` },
    { name: 'Barracuda', host: `${reversed}.b.barracudacentral.org` },
    { name: 'SpamCop', host: `${reversed}.bl.spamcop.net` },
    { name: 'UCEPROTECT', host: `${reversed}.dnsbl-1.uceprotect.net` },
  ];
  dns.setServers(['8.8.8.8', '8.8.4.4']);
  const results = await Promise.allSettled(dnsbl.map(async bl => {
    try {
      await dns.resolve4(bl.host);
      return { ...bl, listed: true };
    } catch {
      return { ...bl, listed: false };
    }
  }));
  const listed = results.filter(r => r.value?.listed).map(r => r.value.name);
  console.log('[BLACKLIST]', ip, '-', listed.length > 0 ? 'LISTED: ' + listed.join(', ') : 'clean');
  res.json({ ip, listed, clean: listed.length === 0, total: dnsbl.length });
});

// ─── BGP / ASN INFO ───────────────────────────────────────
app.get('/api/asn/:asn', async (req, res) => {
  try {
    const asnNum = req.params.asn.replace(/AS/i, '');
    const [info, prefixes, peers] = await Promise.allSettled([
      fetch(`https://api.bgpview.io/asn/${asnNum}`).then(r => r.json()),
      fetch(`https://api.bgpview.io/asn/${asnNum}/prefixes`).then(r => r.json()),
      fetch(`https://api.bgpview.io/asn/${asnNum}/peers`).then(r => r.json()),
    ]);
    res.json({
      info: info.value?.data || {},
      prefixes: (prefixes.value?.data?.ipv4_prefixes || []).slice(0, 10),
      peers: (peers.value?.data?.ipv4_peers || []).slice(0, 10),
    });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ─── ABUSEIPDB ────────────────────────────────────────────
app.get('/api/abuse/:ip', async (req, res) => {
  try {
    const r = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(req.params.ip)}&maxAgeInDays=90`, {
      headers: { 'Key': ABUSE_KEY, 'Accept': 'application/json' }
    });
    const data = await r.json();
    console.log('[ABUSE] Score:', data?.data?.abuseConfidenceScore);
    res.json(data);
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ─── REPUTATION SCORE (multi-sources) ────────────────────
app.get('/api/reputation/:ip', async (req, res) => {
  const ip = req.params.ip;
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return res.json({ score: 0, label: 'N/A' });
  try {
    const [abuse, vt, bl, tor] = await Promise.allSettled([
      fetch(`http://localhost:${process.env.PORT||3000}/api/abuse/${ip}`).then(r => r.json()),
      fetch(`http://localhost:${process.env.PORT||3000}/api/virustotal/${ip}`).then(r => r.json()),
      fetch(`http://localhost:${process.env.PORT||3000}/api/blacklist/${ip}`).then(r => r.json()),
      fetch(`http://localhost:${process.env.PORT||3000}/api/tor/${ip}`).then(r => r.json()),
    ]);
    let score = 0;
    let details = [];
    // AbuseIPDB (0-100)
    const abuseScore = abuse.value?.data?.abuseConfidenceScore || 0;
    score += abuseScore * 0.4;
    if (abuseScore > 0) details.push(`AbuseIPDB: ${abuseScore}%`);
    // VirusTotal
    const vtMalicious = vt.value?.malicious || 0;
    const vtTotal = vt.value?.total || 1;
    const vtScore = Math.round((vtMalicious / vtTotal) * 100);
    score += vtScore * 0.35;
    if (vtMalicious > 0) details.push(`VirusTotal: ${vtMalicious}/${vtTotal}`);
    // Blacklist
    const blListed = bl.value?.listed?.length || 0;
    score += blListed * 8;
    if (blListed > 0) details.push(`Blacklists: ${blListed}`);
    // Tor
    if (tor.value?.isTor) { score += 20; details.push('TOR exit node'); }
    score = Math.min(Math.round(score), 100);
    const label = score >= 75 ? 'MALICIOUS' : score >= 40 ? 'SUSPICIOUS' : score >= 10 ? 'LOW RISK' : 'CLEAN';
    console.log('[REPUTATION]', ip, '-', score, label);
    res.json({ ip, score, label, details });
  } catch(e) { res.json({ score: 0, label: 'N/A', error: e.message }); }
});

// ─── SSL CHECK ────────────────────────────────────────────
app.get('/api/ssl/:host', (req, res) => {
  const host = req.params.host.replace(/^https?:\/\//, '').split('/')[0];
  const isIp = /^\d+\.\d+\.\d+\.\d+$/.test(host);
  const tls = require('tls');
  try {
    const opts = { rejectUnauthorized: false };
    if (!isIp) opts.servername = host;
    const sock = tls.connect(443, host, opts, () => {
      const cert = sock.getPeerCertificate(true);
      sock.end();
      if (!cert || !cert.subject) return res.json({ error: 'No cert' });
      res.json({
        subject: cert.subject?.CN || 'N/A', issuer: cert.issuer?.O || cert.issuer?.CN || 'N/A',
        validFrom: cert.valid_from || 'N/A', validTo: cert.valid_to || 'N/A',
        serial: cert.serialNumber || 'N/A', fingerprint: cert.fingerprint || 'N/A',
        san: cert.subjectaltname || 'N/A', valid: new Date(cert.valid_to) > new Date()
      });
    });
    sock.on('error', e => res.json({ error: e.message }));
    sock.setTimeout(6000, () => { sock.destroy(); res.json({ error: 'timeout' }); });
  } catch(e) { res.json({ error: e.message }); }
});

// ─── LEAK SEARCH ──────────────────────────────────────────
app.post('/api/intelx/search', async (req, res) => {
  const { query } = req.body;
  if (!query) return res.json({ records: [], error: 'No query' });
  console.log('[Leak] Searching:', query);
  const records = [];
  try {
    const r1 = await fetch(`${INTELX_BASE}/intelligent/search`, {
      method: 'POST',
      headers: { 'x-key': INTELX_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ term: query, buckets: ['leaks.public.general'], lookuplevel: 0, maxresults: 100, timeout: 20, datefrom: '', dateto: '', sort: 4, media: 0, terminate: [] })
    });
    const text1 = await r1.text();
    if (text1 && text1.trim()) {
      const j1 = JSON.parse(text1);
      if (j1.id) {
        await new Promise(r => setTimeout(r, 3000));
        const r2 = await fetch(`${INTELX_BASE}/intelligent/search/result?id=${j1.id}&limit=100&offset=0`, { headers: { 'x-key': INTELX_KEY } });
        const text2 = await r2.text();
        if (text2 && text2.trim()) {
          const j2 = JSON.parse(text2);
          (j2.records || []).forEach(rec => records.push({
            name: rec.name || rec.systemid || 'UNKNOWN',
            bucket: rec.bucket || 'leaks.public.general',
            date: rec.date ? rec.date.slice(0, 10) : 'N/A',
            size: rec.size || null, storageid: rec.storageid || null, media: rec.media || null,
          }));
          console.log('[IntelX] Records:', (j2.records||[]).length);
        }
      }
    }
  } catch(e) { console.log('[IntelX] Error:', e.message); }
  try {
    const r = await fetch(`https://leakcheck.io/api/public?check=${encodeURIComponent(query)}`, { headers: { 'User-Agent': 'CryptX-OSINT-Tool' } });
    if (r.ok) {
      const data = await r.json();
      if (data.found && Array.isArray(data.sources)) {
        data.sources.forEach(s => records.push({
          name: typeof s === 'string' ? s : (s.name || 'Unknown'),
          bucket: 'leakcheck.io', date: s.date || 'N/A', size: null,
          description: `Champs : ${Array.isArray(data.fields) ? data.fields.join(', ') : 'N/A'}`, totalFound: data.found
        }));
      }
    }
  } catch(e) { console.log('[LeakCheck] Error:', e.message); }
  console.log('[Leak] Total:', records.length);
  res.json({ records, total: records.length });
});

// ─── FILE VIEW ────────────────────────────────────────────
app.get('/api/file/view/:storageid', async (req, res) => {
  try {
    const { storageid } = req.params;
    const { bucket = 'leaks.public.general' } = req.query;
    const r = await fetch(`${INTELX_BASE}/file/view?f=1&storageid=${storageid}&bucket=${encodeURIComponent(bucket)}&k=${INTELX_KEY}`, {
      headers: { 'x-key': INTELX_KEY, 'Accept': 'text/plain, */*' }
    });
    const buffer = await r.buffer();
    let text = '';
    try {
      text = buffer.toString('utf-8');
      const nullCount = (text.match(/\x00/g) || []).length;
      if (nullCount > text.length * 0.1) text = buffer.toString('latin1');
    } catch(e) { text = buffer.toString('latin1'); }
    const lines = text.split(/\r?\n/).map(l => l.trim()).filter(l => l.length > 0 && l.length < 500).slice(0, 300);
    res.json({ lines, total: lines.length });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ─── SERVE FRONTEND ───────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`\n🔴 CryptX running on http://localhost:${PORT}\n`));
