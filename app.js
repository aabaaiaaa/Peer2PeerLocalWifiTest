/* P2P Wifi Ping Pong — single-page WebRTC (PeerJS) connectivity test.
 * No backend except the public PeerJS signalling server (0.peerjs.com)
 * and, in relay mode, a TURN server. */
(() => {
  'use strict';

  const VERSION = 'v1.3.6';
  const ID_PREFIX = 'p2pwt-';

  // ---------- URL params ----------
  const params = new URLSearchParams(location.search);
  const hashParams = new URLSearchParams(location.hash.slice(1));
  const MODES = {
    auto: {
      label: 'Auto',
      desc: 'Auto: Google STUN (+ your custom TURN relay if set). Tries direct routes first, then the relay if you have one.',
    },
    local: {
      label: 'Local only',
      desc: 'Local only: no STUN/TURN servers. Only the devices\' own wifi addresses are tried. Works only if the devices can reach each other directly on the LAN.',
    },
    stun: {
      label: 'STUN only',
      desc: 'STUN only: local addresses + public addresses found via Google STUN. No relay. Tests direct and router "hairpin" routes.',
    },
    relay: {
      label: 'Relay only',
      desc: 'Relay only: forces all traffic through your custom TURN relay (set it below; no free public relay works any more). Should work almost anywhere, but it is not direct.',
    },
  };
  const mode = MODES[params.get('mode')] ? params.get('mode') : 'auto';
  const joinId = (params.get('join') || '').trim() || null;
  const role = joinId ? 'guest' : 'host';
  const reveal = params.get('reveal') === '1';
  const debugLevel = Math.max(0, Math.min(3, parseInt(params.get('debug') || '2', 10) || 0));

  const $ = (id) => document.getElementById(id);

  // ---------- Logging ----------
  const t0 = performance.now();
  const logLines = [];
  let remoteLogText = '';
  const logEl = $('log');

  function fmt(v) {
    if (v instanceof Error) return `${v.name}: ${v.message}`;
    if (typeof v === 'string') return v;
    try {
      const s = JSON.stringify(v);
      return s && s.length > 400 ? s.slice(0, 400) + '…' : s;
    } catch (e) {
      return String(v);
    }
  }

  function log(msg, level = 'info') {
    const d = new Date();
    const line = `${d.toISOString().slice(11, 23)} +${((performance.now() - t0) / 1000).toFixed(3)}s [${level}] ${msg}`;
    logLines.push(line);
    if (logLines.length > 4000) logLines.shift();
    logEl.textContent += line + '\n';
    if (logEl.textContent.length > 200000) logEl.textContent = logEl.textContent.slice(-150000);
    logEl.scrollTop = logEl.scrollHeight;
    (level === 'error' ? console.error : level === 'warn' ? console.warn : console.log)(line);
  }

  window.addEventListener('error', (e) => log(`window error: ${e.message} @ ${e.filename}:${e.lineno}`, 'error'));
  window.addEventListener('unhandledrejection', (e) => log(`unhandled rejection: ${fmt(e.reason)}`, 'error'));
  document.addEventListener('visibilitychange', () => log(`page visibility: ${document.visibilityState}`));
  window.addEventListener('online', () => log('browser reports: online'));
  window.addEventListener('offline', () => log('browser reports: OFFLINE', 'warn'));

  function netInfo() {
    const c = navigator.connection;
    if (!c) return 'navigator.connection not available';
    return `type=${c.type || '?'} effectiveType=${c.effectiveType || '?'} downlink=${c.downlink ?? '?'}Mbps rtt=${c.rtt ?? '?'}ms`;
  }
  if (navigator.connection && navigator.connection.addEventListener) {
    navigator.connection.addEventListener('change', () => log(`network changed: ${netInfo()}`, 'warn'));
  }

  // ---------- Address helpers (mask before logging) ----------
  function classifyAddr(a) {
    if (!a) return 'none';
    a = String(a).toLowerCase();
    if (a.endsWith('.local')) return 'mdns-hidden';
    if (a.includes(':')) {
      if (a.startsWith('fe80')) return 'ipv6-linklocal';
      if (a.startsWith('fc') || a.startsWith('fd')) return 'ipv6-private';
      if (a === '::1') return 'loopback';
      return 'ipv6-public';
    }
    const p = a.split('.').map(Number);
    if (p.length !== 4 || p.some(isNaN)) return 'unknown';
    if (p[0] === 0) return 'unspecified';
    if (p[0] === 127) return 'loopback';
    if (p[0] === 10) return 'private-10.x';
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return 'private-172.x';
    if (p[0] === 192 && p[1] === 168) return 'private-192.168.x';
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return 'cgnat-100.64.x';
    if (p[0] === 169 && p[1] === 254) return 'linklocal-169.254';
    return 'public';
  }
  // Cloudflare WARP / Zero Trust egress ranges (104.28.0.0/14, 2a09:bac0::/29).
  function isCloudflareWarp(a) {
    a = String(a || '').toLowerCase();
    if (/^2a09:bac[0-7]:/.test(a)) return true;
    const p = a.split('.').map(Number);
    return p.length === 4 && p[0] === 104 && p[1] >= 28 && p[1] <= 31;
  }
  function isPrivateV4(a) {
    return /^private-|^cgnat|^linklocal/.test(classifyAddr(a));
  }
  function maskAddr(a) {
    if (!a) return '?';
    a = String(a);
    if (a.toLowerCase().endsWith('.local')) return a.slice(0, 8) + '….local';
    if (a.includes(':')) return a.split(':').slice(0, 2).join(':') + ':…';
    const p = a.split('.');
    if (p.length !== 4) return a;
    if (isPrivateV4(a)) return `${p[0]}.${p[1]}.${p[2]}.x`; // private: keep subnet, useful for diagnosis
    return `${p[0]}.${p[1]}.x.x`;
  }
  function subnet24(a) {
    const p = String(a).split('.');
    return p.length === 4 ? p.slice(0, 3).join('.') : null;
  }

  function parseCand(str) {
    if (!str) return null;
    const m = str.match(/candidate:\S+ (\d+) (\w+) (\d+) (\S+) (\d+) typ (\w+)/i);
    if (!m) return null;
    const tcp = str.match(/tcptype (\w+)/);
    return {
      component: m[1],
      protocol: m[2].toLowerCase(),
      priority: +m[3],
      address: m[4],
      port: +m[5],
      type: m[6],
      tcptype: tcp ? tcp[1] : null,
    };
  }
  function describeCand(c) {
    if (!c) return '(unparsed)';
    return `${c.type} ${c.protocol}${c.tcptype ? '/' + c.tcptype : ''} ${maskAddr(c.address)}:${c.port} [${classifyAddr(c.address)}]`;
  }

  // ---------- ICE config ----------
  const GOOGLE_STUN = { urls: 'stun:stun.l.google.com:19302' };
  // NOTE: there is no working free public TURN relay any more:
  //  - PeerJS's own (eu-0/us-0.turn.peerjs.com) have no DNS records,
  //  - Metered Open Relay and freestun.net time out (tested Nov 2026, UDP + TCP).
  // So relaying needs your own TURN details (e.g. free metered.ca account) in "Custom TURN server".
  let turnServers = [];
  // Never log what was typed into the TURN box verbatim: it may hold an API key or credential.
  function safeUrl(u) {
    return String(u).trim().replace(/\?.*$/, '?…').slice(0, 80);
  }

  // Metered-style credentials API: https://<app>.metered.live/api/v1/turn/credentials?apiKey=...
  // returns [{urls, username, credential}, ...]. Fetched once per page load.
  async function fetchTurnApi(url) {
    try {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 5000);
      const r = await fetch(url, { signal: ctl.signal, cache: 'no-store' });
      clearTimeout(timer);
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const j = await r.json();
      const list = (Array.isArray(j) ? j : j.iceServers || []).filter((s) => s && s.urls);
      log(`TURN: fetched ${list.length} server entr${list.length === 1 ? 'y' : 'ies'} from the credentials API (${safeUrl(url)})`);
      return list;
    } catch (e) {
      log(`TURN: credentials API request failed (${safeUrl(url)}): ${fmt(e)}`, 'error');
      return [];
    }
  }

  async function buildTurn() {
    if (!customTurn) return [];
    const typed = [].concat(customTurn.urls).map((u) => String(u).trim()).filter(Boolean);
    // Either turn:/turns: URLs with the username/credential from the box, or a credentials API URL.
    let entries = [];
    for (const u of typed) {
      if (/^https:\/\/|^http:\/\/localhost[:/]/i.test(u)) entries = entries.concat(await fetchTurnApi(u));
      else entries.push({ urls: u, username: customTurn.username, credential: customTurn.credential });
    }
    // Keep TURN usage small: one URL per transport (UDP, TCP, TLS), because every URL makes the
    // browser open its own relay allocation. For turn: URLs, swap the hostname for its IP from
    // Google DNS-over-HTTPS in case local DNS (e.g. a VPN's DNS proxy) cannot resolve it.
    const cands = [];
    for (const e of entries) {
      for (const u of [].concat(e.urls)) {
        const m = String(u).trim().match(/^(turns?):([^:?]+)(:\d+)?(\?.*)?$/i);
        if (!m) {
          if (!/^stuns?:/i.test(String(u))) log(`ignoring TURN entry that is not a turn:/turns: URL: ${safeUrl(u)}`, 'warn');
          continue;
        }
        const kind = m[1].toLowerCase() === 'turns' ? 'tls' : /transport=tcp/i.test(m[4] || '') ? 'tcp' : 'udp';
        // UDP to port 443 is often blocked (treated as QUIC), so prefer any other UDP port.
        const rank = kind === 'udp' && m[3] === ':443' ? 1 : 0;
        cands.push({ m, kind, rank, e, raw: String(u).trim() });
      }
    }
    cands.sort((a, b) => a.rank - b.rank);
    const picked = {};
    for (const c of cands) {
      if (picked[c.kind]) continue;
      let url = c.raw;
      if (c.kind !== 'tls' && !/^[\d.]+$/.test(c.m[2])) {
        const ips = await dohResolve(c.m[2]);
        if (ips.length) url = `${c.m[1]}:${ips[0]}${c.m[3] || ''}${c.m[4] || ''}`;
      }
      picked[c.kind] = { urls: [url], username: c.e.username, credential: c.e.credential };
    }
    const servers = ['udp', 'tcp', 'tls'].map((x) => picked[x]).filter(Boolean);
    log(`TURN: using ${servers.map((s) => s.urls[0]).join(', ') || 'nothing'}` +
      (cands.length > servers.length ? ` (one per transport; skipped ${cands.length - servers.length} to save relay traffic)` : ''));
    if (!servers.length) log('TURN: details are set but contain no usable turn:/turns: URL (or the credentials API failed)', 'error');
    else if (!picked.tcp && !picked.tls) log('TURN: only UDP configured. If UDP is blocked on a network, add the ?transport=tcp and turns: URLs too.', 'warn');
    return servers;
  }

  const dohCache = {};
  async function dohResolve(host) {
    if (dohCache[host]) return dohCache[host];
    dohCache[host] = (async () => {
      // Cloudflare first: relay providers (e.g. metered) pick the nearest server from where the
      // lookup comes from, and Google's DoH gave a server ~170ms further away than Cloudflare's.
      const providers = [
        ['Cloudflare', `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`],
        ['Google', `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`],
      ];
      for (const [name, url] of providers) {
        try {
          const ctl = new AbortController();
          const timer = setTimeout(() => ctl.abort(), 3000);
          const r = await fetch(url, { signal: ctl.signal, headers: { accept: 'application/dns-json' } });
          clearTimeout(timer);
          const j = await r.json();
          const ips = (j.Answer || []).filter((a) => a.type === 1).map((a) => a.data)
            .filter((ip) => classifyAddr(ip) === 'public' && !ip.startsWith('192.0.2.'));
          log(`DNS-over-HTTPS (${name}): ${host} -> ${ips.length ? ips.join(', ') : 'no A record'}`);
          if (ips.length) return ips;
        } catch (e) {
          log(`DNS-over-HTTPS (${name}) lookup for ${host} failed: ${fmt(e)}`, 'warn');
        }
      }
      return [];
    })();
    return dohCache[host];
  }

  function loadTurn() {
    let t = null;
    try {
      const h = hashParams.get('turn');
      if (h) t = JSON.parse(atob(h));
      if (t) {
        // remember on this device, then drop the details from the address bar so they are
        // not copied or shared along with the URL by accident
        try { localStorage.setItem('p2pwt-turn', JSON.stringify(t)); } catch (e) { /* storage blocked */ }
        history.replaceState(null, '', location.pathname + location.search);
      }
    } catch (e) {
      log('could not parse TURN details from link', 'warn');
    }
    if (!t) {
      try {
        t = JSON.parse(localStorage.getItem('p2pwt-turn') || 'null');
      } catch (e) { /* storage unavailable */ }
    }
    if (!t || !t.urls || !t.urls.length) return null;
    return t;
  }
  const customTurn = loadTurn();

  function iceConfig() {
    switch (mode) {
      case 'local':
        return { iceServers: [] };
      case 'stun':
        return { iceServers: [GOOGLE_STUN] };
      case 'relay':
        return { iceServers: turnServers, iceTransportPolicy: 'relay' };
      default:
        return { iceServers: [GOOGLE_STUN].concat(turnServers) };
    }
  }
  function redactConfig(cfg) {
    return {
      ...cfg,
      iceServers: (cfg.iceServers || []).map((s) => ({ urls: s.urls, ...(s.username ? { username: String(s.username).slice(0, 4) + '…', credential: '***' } : {}) })),
    };
  }

  // ---------- Diagnostics state ----------
  const diag = {
    local: [],
    remote: [],
    iceErrors: [],
    selected: null,
    iceState: 'new',
    connected: false,
    failed: false,
    remoteHello: null,
  };

  function watchPc(pc) {
    if (!pc || pc.__p2pwtWatched) return;
    pc.__p2pwtWatched = true;
    try {
      log(`RTCPeerConnection created, config=${fmt(redactConfig(pc.getConfiguration()))}`);
    } catch (e) {
      log('RTCPeerConnection created');
    }
    pc.addEventListener('icecandidate', (e) => {
      if (!e.candidate || !e.candidate.candidate) {
        log(`ICE gathering finished: ${diag.local.length} local candidate(s)`);
        return;
      }
      const c = parseCand(e.candidate.candidate);
      if (c) diag.local.push(c);
      log(`local candidate: ${describeCand(c)}`);
      renderDiagnosis();
    });
    pc.addEventListener('icecandidateerror', (e) => {
      const entry = { url: e.url, code: e.errorCode, text: e.errorText };
      diag.iceErrors.push(entry);
      log(`ICE candidate error: url=${e.url} code=${e.errorCode} "${e.errorText}" local=${maskAddr(e.address)}:${e.port ?? ''}`, 'warn');
    });
    pc.addEventListener('icegatheringstatechange', () => log(`iceGatheringState=${pc.iceGatheringState}`));
    pc.addEventListener('signalingstatechange', () => log(`signalingState=${pc.signalingState}`));
    pc.addEventListener('iceconnectionstatechange', () => {
      diag.iceState = pc.iceConnectionState;
      const lvl = /failed|disconnected/.test(pc.iceConnectionState) ? 'warn' : 'info';
      log(`iceConnectionState=${pc.iceConnectionState}`, lvl);
      if (pc.iceConnectionState === 'failed') {
        diag.failed = true;
        setStatus('connection failed', 'bad');
        dumpStats(pc, 'ice failed');
      }
      if (pc.iceConnectionState === 'disconnected') {
        setStatus(diag.connected ? 'connection interrupted…' : 'routes failing…', 'warn');
        dumpStats(pc, 'ice disconnected');
      }
      if (pc.iceConnectionState === 'checking' && !pc.__p2pwtPoll) {
        // Chrome drops the list of tried routes once ICE fails, so snapshot it while checking.
        pc.__p2pwtPoll = setInterval(() => {
          if (['connected', 'completed', 'failed', 'closed'].includes(pc.iceConnectionState)) {
            clearInterval(pc.__p2pwtPoll);
            return;
          }
          dumpStats(pc, 'still checking', true);
        }, 3000);
      }
      if (pc.iceConnectionState === 'connected' || pc.iceConnectionState === 'completed') {
        setTimeout(() => dumpStats(pc, 'ice ' + pc.iceConnectionState), 300);
      }
      renderDiagnosis();
    });
    pc.addEventListener('connectionstatechange', () => {
      log(`connectionState=${pc.connectionState}`, pc.connectionState === 'failed' ? 'warn' : 'info');
      if (pc.connectionState === 'failed') {
        diag.failed = true;
        setStatus('connection failed', 'bad');
        dumpStats(pc, 'connection failed');
        renderDiagnosis();
      }
    });
  }

  function statCandDesc(c) {
    if (!c) return '?';
    let addr = c.address || c.ip;
    if (!addr) {
      // Chrome omits hidden (mDNS) addresses from stats; recover the .local name by port.
      const m = diag.local.concat(diag.remote).find((x) => x.port === c.port && x.protocol === c.protocol && x.type === c.candidateType);
      addr = m ? m.address : 'hidden';
    }
    let s = `${c.candidateType} ${c.protocol} ${maskAddr(addr)}:${c.port} [${classifyAddr(addr)}]`;
    if (c.relayProtocol) s += ` relayProto=${c.relayProtocol}`;
    if (c.url) s += ` via ${c.url}`;
    return s;
  }

  async function dumpStats(pc, why, quiet = false) {
    if (!pc) return;
    let stats;
    try {
      stats = await pc.getStats();
    } catch (e) {
      log(`getStats failed: ${fmt(e)}`, 'warn');
      return;
    }
    const byId = {};
    const pairs = [];
    let selectedId = null;
    stats.forEach((r) => {
      byId[r.id] = r;
      if (r.type === 'candidate-pair') pairs.push(r);
      if (r.type === 'transport' && r.selectedCandidatePairId) selectedId = r.selectedCandidatePairId;
    });
    if (!selectedId) {
      const p = pairs.find((p) => p.nominated && p.state === 'succeeded') || pairs.find((p) => p.selected);
      if (p) selectedId = p.id;
    }
    const sig = pairs.map((p) => `${p.id}:${p.state}:${p.requestsSent}:${p.responsesReceived}`).join('|');
    if (quiet && sig === pc.__p2pwtLastSig) return;
    pc.__p2pwtLastSig = sig;
    if (!pairs.length && pc.__p2pwtLastPairs) {
      log(`--- stats (${why}): Chrome has discarded the route list; last snapshot above is the final state ---`);
      return;
    }
    if (pairs.length) pc.__p2pwtLastPairs = pairs.length;
    // Analyse: did checks to the other device's LAN address get answers? Were its .local names usable?
    let lanSent = 0;
    let lanResp = 0;
    let remoteHostPaired = false;
    for (const p of pairs) {
      const r = byId[p.remoteCandidateId];
      if (!r) continue;
      if (r.candidateType === 'host') remoteHostPaired = true;
      const ra = r.address || r.ip;
      if (r.candidateType === 'host' && ra && isPrivateV4(ra)) {
        lanSent += p.requestsSent || 0;
        lanResp += p.responsesReceived || 0;
      }
    }
    diag.lanNoReply = lanSent >= 20 && lanResp === 0 ? lanSent : 0;
    diag.mdnsUnresolved = !remoteHostPaired && pairs.length > 0 &&
      diag.remote.some((c) => c.type === 'host' && classifyAddr(c.address) === 'mdns-hidden');
    log(`--- stats (${why}): ${pairs.length} candidate pair(s) checked ---`);
    for (const p of pairs) {
      const l = byId[p.localCandidateId];
      const r = byId[p.remoteCandidateId];
      const rtt = p.currentRoundTripTime != null ? `${(p.currentRoundTripTime * 1000).toFixed(1)}ms` : '-';
      log(`  pair ${p.state}${p.nominated ? ' nominated' : ''}${p.id === selectedId ? ' <== SELECTED' : ''}: ` +
        `${statCandDesc(l)}  <->  ${statCandDesc(r)}  rtt=${rtt} req=${p.requestsSent ?? '?'} resp=${p.responsesReceived ?? '?'}`);
    }
    if (selectedId && byId[selectedId]) {
      const p = byId[selectedId];
      const l = byId[p.localCandidateId];
      const r = byId[p.remoteCandidateId];
      diag.selected = { local: l, remote: r, rtt: p.currentRoundTripTime };
      log(`SELECTED ROUTE: ${routeName(l, r)} | local ${statCandDesc(l)} <-> remote ${statCandDesc(r)}`);
    } else {
      log('no selected candidate pair yet');
    }
    renderDiagnosis();
  }

  function routeName(l, r) {
    const lt = l && l.candidateType;
    const rt = r && r.candidateType;
    if (lt === 'relay' || rt === 'relay') return 'RELAY (via TURN server, not direct)';
    if (lt === 'host' && rt === 'host') return 'DIRECT over local network (LAN)';
    if (lt === 'srflx' || rt === 'srflx') return 'via PUBLIC address (NAT / router hairpin)';
    if (lt === 'prflx' || rt === 'prflx') return 'DIRECT (peer-reflexive, discovered during checks)';
    return `${lt}/${rt}`;
  }

  // ---------- Diagnosis (human-readable hints) ----------
  function renderDiagnosis() {
    const items = [];
    const L = diag.local;
    const R = diag.remote;
    const count = (arr, t) => arr.filter((c) => c.type === t).length;
    items.push(`Mode: <b>${MODES[mode].label}</b>${reveal ? ' + reveal local IPs' : ''}. Role: ${role}. Network: ${netInfo()}`);
    if (L.length) {
      items.push(`This device offered ${L.length} route(s): host=${count(L, 'host')} srflx(public)=${count(L, 'srflx')} relay=${count(L, 'relay')}`);
    }
    if (R.length) {
      items.push(`Other device offered ${R.length} route(s): host=${count(R, 'host')} srflx(public)=${count(R, 'srflx')} relay=${count(R, 'relay')}`);
    }
    const hints = []; // troubleshooting hints: shown only while not connected
    const localHosts = L.filter((c) => c.type === 'host');
    const remoteHosts = R.filter((c) => c.type === 'host');
    if (localHosts.length && localHosts.every((c) => classifyAddr(c.address) === 'mdns-hidden')) {
      hints.push('This device hides its local IP behind a random ".local" name (normal for Chrome). If the other device cannot resolve it, the direct LAN route fails. Try ticking "Reveal real local IPs" on both devices.');
    }
    if (remoteHosts.length && remoteHosts.every((c) => classifyAddr(c.address) === 'mdns-hidden')) {
      hints.push('The other device hides its local IP behind ".local" names, so this device has to resolve them over the wifi (mDNS). If the direct route fails, tick "Reveal real local IPs" on the OTHER device so its real IP is sent instead.');
    }
    const warpL = L.some((c) => c.type === 'srflx' && isCloudflareWarp(c.address));
    const warpR = R.some((c) => c.type === 'srflx' && isCloudflareWarp(c.address));
    if (warpL || warpR) {
      hints.push(`<b>${warpL ? 'This' : 'The other'} device goes out through Cloudflare WARP (VPN)</b>: its public address is a Cloudflare one. Traffic can't come back in through WARP, so the public-address route won't work; only the direct LAN route (if WARP allows local traffic) or a TURN relay can.`);
    }
    if ((mode === 'relay' || mode === 'auto') && customTurn && !turnServers.length) {
      items.push('TURN details are set but none are usable. The box needs turn:/turns: URLs with username and credential, or the Metered credentials API URL. The log says what failed.');
    } else if ((mode === 'relay' || mode === 'auto') && !turnServers.length && !diag.selected) {
      // only worth saying when not connected: the other device's relay may be enough
      hints.push(mode === 'relay'
        ? 'No TURN relay configured on this device, so Relay mode cannot connect (it needs a relay on this device). Add one under "Custom TURN server", or use Auto.'
        : 'No TURN relay configured on this device. That is fine if the other device has one; otherwise add your own under "Custom TURN server" (free public relays no longer work).');
    }
    const vpnish = localHosts.filter((c) => /private-10|private-172|cgnat/.test(classifyAddr(c.address)));
    if (vpnish.length) {
      hints.push(`This device has address(es) in ${[...new Set(vpnish.map((c) => maskAddr(c.address)))].join(', ')}. On a laptop these are often a VPN or virtual adapter rather than the wifi.`);
    }
    if ((mode === 'auto' || mode === 'stun') && L.length && (diag.iceGatheringDone || diag.failed) && !count(L, 'srflx')) {
      hints.push('No public (srflx) address found: STUN got no answer. Outbound UDP may be blocked (VPN/firewall).');
    }
    if ((mode === 'auto' || mode === 'relay') && turnServers.length && (diag.iceGatheringDone || diag.failed) && !count(L, 'relay')) {
      const udpTimedOut = diag.iceErrors.some((e) => /^turn:/i.test(e.url || '') && /udp/i.test(e.url || '') && /timed out/i.test(e.text || ''));
      const hasTcpTls = turnServers.some((s) => [].concat(s.urls).some((u) => /^turns:|transport=tcp/i.test(u)));
      hints.push('No relay candidate: this device could not reach the TURN server.' +
        (udpTimedOut ? (hasTcpTls ? ' UDP to the relay timed out; TCP/TLS also did not work.' : ' <b>UDP to the relay timed out and no TCP/TLS URL is configured</b>: add the <code>?transport=tcp</code> and <code>turns:…:443?transport=tcp</code> URLs.') : ''));
    }
    // same LAN subnet?
    const lv4 = localHosts.filter((c) => isPrivateV4(c.address)).map((c) => subnet24(c.address));
    const rv4 = remoteHosts.filter((c) => isPrivateV4(c.address)).map((c) => subnet24(c.address));
    const shared = lv4.filter((s) => rv4.includes(s));
    if (shared.length) {
      hints.push(`Both devices are on the same subnet (${shared[0]}.x): a direct LAN route should be possible. If it still fails, something is blocking device-to-device traffic (laptop firewall, VPN "block local LAN", or router client isolation).`);
    } else if (lv4.length && rv4.length) {
      hints.push(`The devices' local addresses are on different subnets (${[...new Set(lv4)].join(', ')} vs ${[...new Set(rv4)].join(', ')}). Probably not on the same LAN segment from WebRTC's point of view (VPN?).`);
    }
    const lPub = L.filter((c) => c.type === 'srflx').map((c) => c.address);
    const rPub = R.filter((c) => c.type === 'srflx').map((c) => c.address);
    if (lPub.some((a) => rPub.includes(a))) {
      hints.push('Both devices have the same public IP (same internet connection). The public route then needs router "hairpin" support, which many home routers lack.');
    } else if (lPub.length && rPub.length) {
      hints.push('The devices have different public IPs: one is likely going out via a VPN or mobile data, so they look like they are on different networks.');
    }
    if (diag.lanNoReply) {
      hints.push(`<b>${diag.lanNoReply} checks sent to the other device's wifi address got NO reply.</b> Something on this device is stopping LAN traffic. Usually a VPN that routes the local subnet into its tunnel. For Cloudflare WARP, run <code>warp-cli override local-network allow</code> (if your company allows it), then retry. Otherwise check the firewall.`);
    }
    if (diag.mdnsUnresolved) {
      hints.push('<b>This device could not resolve the other device&#39;s ".local" names</b>, so the direct LAN route was never tried from this side. Tick "Reveal real local IPs" on the other device.');
    }
    const connected = !!diag.selected && !diag.failed;
    if (!connected) items.push(...hints);
    else if (hints.length) items.push(`<span class="small">${hints.length} troubleshooting hint(s) hidden while connected. They are still included in Copy logs, and reappear if the connection fails.</span>`);
    diag.allHints = hints;
    if (diag.selected) {
      const rtt = diag.selected.rtt != null ? ` (ICE RTT ${(diag.selected.rtt * 1000).toFixed(1)}ms)` : '';
      items.push(`<b>Connected route: ${routeName(diag.selected.local, diag.selected.remote)}</b>${rtt}`);
    }
    if (diag.failed) {
      items.push('<b>Connection failed.</b> Copy the logs from both devices (or use "Get other device\'s logs" if connected once) and try the other modes.');
    }
    if (diag.remoteHello && diag.remoteHello.ver !== VERSION) {
      items.push(`Version mismatch: other device runs ${diag.remoteHello.ver}. Reload both pages.`);
    }
    $('diagnosis').innerHTML = items.map((s) => `<li>${s}</li>`).join('');
  }
  function diagnosisText() {
    const shown = [...$('diagnosis').querySelectorAll('li')].map((li) => '- ' + li.textContent);
    const hidden = diag.selected && !diag.failed
      ? (diag.allHints || []).map((h) => '- (hint) ' + h.replace(/<[^>]+>/g, '').replace(/&#39;/g, "'"))
      : [];
    return shown.concat(hidden).join('\n');
  }

  // ---------- Status ----------
  function setStatus(text, kind = 'idle') {
    const el = $('status');
    el.textContent = text;
    el.className = `pill status-${kind}`;
  }

  // ---------- UI setup ----------
  $('version').textContent = VERSION;
  const modesEl = $('modes');
  for (const [key, m] of Object.entries(MODES)) {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = m.label;
    if (key === mode) b.classList.add('active');
    b.addEventListener('click', () => navigate({ mode: key }));
    modesEl.appendChild(b);
  }
  $('mode-desc').textContent = MODES[mode].desc;
  $('reveal').checked = reveal;
  $('reveal').addEventListener('change', (e) => navigate({ reveal: e.target.checked }));

  if (customTurn) {
    $('turn-urls').value = [].concat(customTurn.urls).join(', ');
    $('turn-user').value = customTurn.username || '';
    $('turn-cred').value = customTurn.credential || '';
  }
  try { $('turn-in-link').checked = localStorage.getItem('p2pwt-turn-in-link') === '1'; } catch (e) { /* ignore */ }
  $('turn-save').addEventListener('click', () => {
    const urls = $('turn-urls').value.split(',').map((s) => s.trim()).filter(Boolean);
    const t = urls.length ? { urls, username: $('turn-user').value.trim(), credential: $('turn-cred').value } : null;
    try {
      if (t) localStorage.setItem('p2pwt-turn', JSON.stringify(t));
      else localStorage.removeItem('p2pwt-turn');
      localStorage.setItem('p2pwt-turn-in-link', $('turn-in-link').checked ? '1' : '0');
    } catch (e) {
      log('could not save TURN details (storage blocked)', 'warn');
    }
    navigate({}, true);
  });

  function baseUrl() {
    return location.origin + location.pathname;
  }
  function navigate(changes, dropHash = false) {
    const q = new URLSearchParams();
    const m = changes.mode || mode;
    const r = changes.reveal !== undefined ? changes.reveal : reveal;
    // Host switching mode = fresh session. Guest keeps the host code.
    if (joinId) q.set('join', joinId);
    if (m !== 'auto') q.set('mode', m);
    if (r) q.set('reveal', '1');
    if (debugLevel !== 2) q.set('debug', String(debugLevel));
    const qs = q.toString();
    location.href = baseUrl() + (qs ? '?' + qs : '') + (dropHash ? '' : location.hash);
  }
  $('new-session').addEventListener('click', () => {
    const q = new URLSearchParams();
    if (mode !== 'auto') q.set('mode', mode);
    if (reveal) q.set('reveal', '1');
    const qs = q.toString();
    location.href = baseUrl() + (qs ? '?' + qs : '');
  });

  function joinUrlFor(id) {
    const q = new URLSearchParams();
    q.set('join', id);
    if (mode !== 'auto') q.set('mode', mode);
    if (reveal) q.set('reveal', '1');
    let url = baseUrl() + '?' + q.toString();
    let includeTurn = false;
    try { includeTurn = localStorage.getItem('p2pwt-turn-in-link') === '1'; } catch (e) { /* ignore */ }
    if (customTurn && includeTurn) url += '#turn=' + btoa(JSON.stringify(customTurn));
    return url;
  }

  // ---------- Logs copy / share ----------
  function fullLogText() {
    const safeUrl = location.href.split('#')[0];
    const header = [
      `===== P2P Wifi Ping Pong ${VERSION} — ${role.toUpperCase()} — ${new Date().toISOString()} =====`,
      `url: ${safeUrl}`,
      `userAgent: ${navigator.userAgent}`,
      `network: ${netInfo()}`,
      `mode: ${mode} reveal=${reveal} customTurn=${customTurn ? 'yes' : 'no'}`,
      `ice config: ${fmt(redactConfig(iceConfig()))}`,
      'diagnosis:',
      diagnosisText(),
      '----- log -----',
    ].join('\n');
    let txt = header + '\n' + logLines.join('\n');
    if (remoteLogText) txt += '\n\n' + remoteLogText;
    return txt;
  }
  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand('copy'); } catch (e2) { ok = false; }
      ta.remove();
      return ok;
    }
  }
  $('copy-logs').addEventListener('click', async () => {
    const ok = await copyText(fullLogText());
    $('copy-logs').textContent = ok ? 'Copied!' : 'Copy failed — use Share';
    setTimeout(() => ($('copy-logs').textContent = 'Copy logs'), 2000);
  });
  if (navigator.share) {
    $('share-logs').classList.remove('hidden');
    $('share-logs').addEventListener('click', () => {
      navigator.share({ title: `P2P logs ${VERSION}`, text: fullLogText() }).catch((e) => log(`share cancelled/failed: ${fmt(e)}`));
    });
  }
  $('copy-link').addEventListener('click', async () => {
    const ok = await copyText($('join-link').href);
    $('copy-link').textContent = ok ? 'copied' : 'copy failed';
    setTimeout(() => ($('copy-link').textContent = 'copy link'), 2000);
  });
  $('pull-logs').addEventListener('click', () => {
    if (conn && conn.open) {
      send({ t: 'logs-req' });
      log('requested logs from other device');
    }
  });

  // ---------- Startup ----------
  log(`P2P Wifi Ping Pong ${VERSION} starting as ${role.toUpperCase()}${joinId ? ' joining ' + joinId : ''}`);
  log(`userAgent: ${navigator.userAgent}`);
  log(`network: ${netInfo()}`);
  log(`mode=${mode} reveal=${reveal} debug=${debugLevel} customTurn=${customTurn ? 'yes' : 'no'} secureContext=${window.isSecureContext}`);
  renderDiagnosis();

  let peer = null;
  let conn = null;
  let connectTimer = null;
  let mediaStream = null;

  async function start() {
    if (typeof window.Peer === 'undefined') {
      log('PeerJS library failed to load from unpkg.com (blocked or offline?)', 'error');
      setStatus('PeerJS failed to load', 'bad');
      return;
    }
    if (typeof window.RTCPeerConnection === 'undefined') {
      log('This browser has no WebRTC (RTCPeerConnection missing)', 'error');
      setStatus('no WebRTC', 'bad');
      return;
    }
    turnServers = await buildTurn();
    renderDiagnosis();
    if (mode === 'relay' && !turnServers.length && !customTurn) {
      log('Relay mode needs a TURN server: open "Custom TURN server" and add one (there is no working free public relay). This attempt cannot connect.', 'error');
    }
    log(`ice config: ${fmt(redactConfig(iceConfig()))}`);
    if (reveal) {
      try {
        log('requesting mic permission so Chrome exposes real local IPs instead of .local names…');
        mediaStream = await navigator.mediaDevices.getUserMedia({ audio: true });
        log('mic permission granted; keeping stream open while the page is open (mic is not sent anywhere)');
      } catch (e) {
        log(`mic permission not granted (${fmt(e)}); local IPs will stay hidden`, 'warn');
      }
    }
    if (role === 'host') startHost();
    else startGuest();
  }

  function randomId() {
    const chars = 'abcdefghjkmnpqrstuvwxyz23456789';
    let s = '';
    const buf = new Uint32Array(6);
    crypto.getRandomValues(buf);
    for (const n of buf) s += chars[n % chars.length];
    return s;
  }

  function makePeer(id) {
    const p = new window.Peer(id, {
      config: iceConfig(),
      debug: debugLevel,
      logFunction: (level, ...rest) => {
        const lvl = level === 1 ? 'error' : level === 2 ? 'warn' : 'debug';
        log('peerjs: ' + rest.slice(rest[0] === 'PeerJS: ' ? 1 : 0).map(fmt).join(' '), lvl);
      },
    });
    p.on('open', (myId) => {
      log(`signalling server connected (0.peerjs.com), my id=${myId}`);
      hookSocket(p);
    });
    p.on('error', (err) => {
      log(`peer error type=${err.type} message=${err.message}`, 'error');
      if (err.type === 'peer-unavailable') {
        setStatus('host code not found', 'bad');
        $('guest-msg').textContent = 'The other device\'s code was not found. Is its page still open? Scan a fresh QR code.';
        $('retry').classList.remove('hidden');
      } else if (err.type === 'network' || err.type === 'server-error' || err.type === 'socket-error') {
        setStatus('signalling server problem', 'bad');
      }
    });
    p.on('disconnected', () => {
      log('disconnected from signalling server (P2P link, if any, is unaffected)', 'warn');
      setTimeout(() => {
        if (!p.destroyed && p.disconnected) {
          log('reconnecting to signalling server…');
          try { p.reconnect(); } catch (e) { log(`reconnect failed: ${fmt(e)}`, 'warn'); }
        }
      }, 2000);
    });
    p.on('close', () => log('peer destroyed'));
    return p;
  }

  // Watch signalling messages to log the other device's candidates.
  function hookSocket(p) {
    if (!p.socket || p.socket.__p2pwtHooked) return;
    p.socket.__p2pwtHooked = true;
    try {
      p.socket.on('message', (m) => {
        if (!m || !m.type) return;
        if (m.type === 'CANDIDATE' && m.payload && m.payload.candidate) {
          const cs = m.payload.candidate.candidate;
          if (!cs) return;
          const c = parseCand(cs);
          if (c) diag.remote.push(c);
          log(`remote candidate: ${describeCand(c)}`);
          renderDiagnosis();
        } else if (m.type === 'OFFER' || m.type === 'ANSWER') {
          log(`signalling: received ${m.type} from ${m.src}`);
          const sdp = m.payload && m.payload.sdp && m.payload.sdp.sdp;
          if (sdp) {
            for (const line of sdp.split(/\r?\n/)) {
              if (line.startsWith('a=candidate:')) {
                const c = parseCand(line.slice(2));
                if (c) { diag.remote.push(c); log(`remote candidate (in SDP): ${describeCand(c)}`); }
              }
            }
          }
        } else if (m.type === 'EXPIRE' || m.type === 'ID-TAKEN' || m.type === 'ERROR') {
          log(`signalling: ${m.type} ${fmt(m.payload)}`, 'warn');
        }
      });
    } catch (e) {
      log(`could not hook signalling socket: ${fmt(e)}`, 'warn');
    }
  }

  function startHost() {
    $('host-view').classList.remove('hidden');
    setStatus('connecting to signalling server…', 'idle');
    const id = ID_PREFIX + randomId();
    peer = makePeer(id);
    peer.on('open', (myId) => {
      showQr(myId);
      setStatus('waiting for other device', 'warn');
    });
    peer.on('connection', (c) => {
      log(`incoming connection request from ${c.peer} metadata=${fmt(c.metadata)}`);
      if (conn && conn.open) {
        log('already connected; rejecting the extra connection', 'warn');
        c.on('open', () => c.close());
        return;
      }
      if (conn) {
        log('replacing previous (unopened) connection attempt');
        try { conn.close(); } catch (e) { /* ignore */ }
      }
      setStatus('negotiating…', 'warn');
      attachConn(c);
    });
    $('join-form').addEventListener('submit', (e) => {
      e.preventDefault();
      let code = $('join-code').value.trim().toLowerCase();
      if (!code) return;
      if (!code.startsWith(ID_PREFIX)) code = ID_PREFIX + code;
      const q = new URLSearchParams(location.search);
      q.set('join', code);
      location.href = baseUrl() + '?' + q.toString() + location.hash;
    });
  }

  function showQr(id) {
    const url = joinUrlFor(id);
    $('my-code').textContent = id;
    $('join-link').href = url;
    $('join-link').textContent = 'join link';
    if (typeof window.qrcode === 'undefined') {
      log('QR library failed to load; use the join link or code instead', 'error');
      $('qr').textContent = 'QR library failed to load — use the code below.';
      return;
    }
    const qr = window.qrcode(0, 'M');
    qr.addData(url);
    qr.make();
    $('qr').innerHTML = qr.createSvgTag({ cellSize: 6, margin: 2, scalable: true });
    log(`QR code ready for ${url.split('#')[0]}${url.includes('#turn=') ? ' (+TURN details in #)' : ''}`);
  }

  function startGuest() {
    $('guest-view').classList.remove('hidden');
    $('target-code').textContent = joinId;
    setStatus('connecting to signalling server…', 'idle');
    peer = makePeer(ID_PREFIX + 'g-' + randomId());
    let connectedOnce = false;
    peer.on('open', () => {
      if (connectedOnce) {
        log('signalling reconnected; not starting a new connection attempt (press Retry for that)');
        return;
      }
      connectedOnce = true;
      connectTo(joinId);
    });
    $('retry').addEventListener('click', () => location.reload());
  }

  function connectTo(id) {
    log(`opening data connection to ${id}…`);
    setStatus('negotiating…', 'warn');
    $('guest-msg').textContent = 'Exchanging connection details and trying routes…';
    const c = peer.connect(id, { reliable: true, serialization: 'json', metadata: { ver: VERSION, mode } });
    attachConn(c);
  }

  function attachConn(c) {
    conn = c;
    diag.local = [];
    diag.remote = [];
    diag.selected = null;
    diag.failed = false;
    diag.iceGatheringDone = false;

    const tryWatch = () => {
      if (c.peerConnection) {
        watchPc(c.peerConnection);
        c.peerConnection.addEventListener('icegatheringstatechange', () => {
          if (c.peerConnection && c.peerConnection.iceGatheringState === 'complete') {
            diag.iceGatheringDone = true;
            renderDiagnosis();
          }
        });
        return true;
      }
      return false;
    };
    if (!tryWatch()) {
      let n = 0;
      const iv = setInterval(() => {
        if (tryWatch() || ++n > 100) clearInterval(iv);
      }, 50);
    }

    clearTimeout(connectTimer);
    const attemptStart = performance.now();
    const countdown = setInterval(() => {
      if (c.open || diag.failed || conn !== c) { clearInterval(countdown); return; }
      setStatus(`trying routes… ${Math.round((performance.now() - attemptStart) / 1000)}s of 30s`, 'warn');
    }, 1000);
    connectTimer = setTimeout(() => {
      if (!c.open) {
        diag.failed = true;
        log('connection did not open within 30s — giving up on this attempt', 'error');
        setStatus('connection timed out', 'bad');
        $('guest-msg').textContent = 'Could not connect. Copy the logs and try another mode.';
        $('retry').classList.remove('hidden');
        dumpStats(c.peerConnection, 'timeout');
        renderDiagnosis();
      }
    }, 30000);

    c.on('open', () => onOpen(c));
    c.on('data', (d) => onData(d));
    c.on('close', () => {
      log('data connection closed', 'warn');
      if (conn === c) {
        setStatus('disconnected', 'bad');
        stopTraffic('connection closed');
        stopGame();
      }
    });
    c.on('error', (e) => log(`data connection error: ${fmt(e)}`, 'error'));
  }

  function send(obj) {
    try {
      if (conn && conn.open) conn.send(obj);
    } catch (e) {
      log(`send failed: ${fmt(e)}`, 'warn');
    }
  }

  function onOpen(c) {
    if (c !== conn) return;
    clearTimeout(connectTimer);
    diag.connected = true;
    diag.failed = false;
    log('DATA CHANNEL OPEN — devices are connected peer-to-peer');
    setStatus('connected', 'ok');
    $('host-view').classList.add('hidden');
    $('guest-view').classList.add('hidden');
    $('game-view').classList.remove('hidden');
    $('pull-logs').classList.remove('hidden');
    send({ t: 'hello', ver: VERSION, role, mode, reveal, ua: navigator.userAgent, net: netInfo() });
    setTimeout(() => dumpStats(c.peerConnection, 'connected'), 500);
    startGame();
    startTraffic();
  }

  // Compact array messages keep the per-message payload small (it all counts on a TURN relay).
  const MSG = { HIT: 1, PING: 2, PONG: 3, PAUSE: 4 };
  const remoteLogParts = [];
  function onData(m) {
    if (Array.isArray(m)) {
      switch (m[0]) {
        case MSG.HIT:
          onHit({ rally: m[1], seq: m[2], ack: m[3] < 0 ? null : m[3], hold: m[4], from: m[5] / 1000, to: m[6] / 1000 });
          return;
        case MSG.PING:
          send([MSG.PONG, m[1], m[2]]);
          return;
        case MSG.PONG:
          addRtt(performance.now() - m[2], 'ping');
          return;
        case MSG.PAUSE:
          setPaused(!!m[1], m[2] || '', true);
          return;
        default:
          log(`unknown message ${fmt(m)}`, 'warn');
          return;
      }
    }
    if (!m || typeof m !== 'object') return;
    switch (m.t) {
      case 'hello':
        diag.remoteHello = m;
        log(`other device: ${m.role} ${m.ver} mode=${m.mode} reveal=${m.reveal} net: ${m.net} ua: ${m.ua}`);
        if (m.ver !== VERSION) log(`VERSION MISMATCH: other device is ${m.ver}, this is ${VERSION}`, 'warn');
        renderDiagnosis();
        break;
      case 'logs-req':
        sendLogs();
        break;
      case 'logs':
        receiveLogPart(m);
        break;
      default:
        log(`unknown message ${fmt(m)}`, 'warn');
    }
  }

  // Logs are gzipped before sending (typically ~10x smaller), then base64'd for the JSON channel.
  async function gzipB64(text) {
    if (typeof CompressionStream === 'undefined') return null;
    const stream = new Blob([text]).stream().pipeThrough(new CompressionStream('gzip'));
    const buf = new Uint8Array(await new Response(stream).arrayBuffer());
    let bin = '';
    for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
    return btoa(bin);
  }
  async function gunzipB64(b64) {
    const bin = atob(b64);
    const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    const stream = new Blob([buf]).stream().pipeThrough(new DecompressionStream('gzip'));
    return new Response(stream).text();
  }
  async function sendLogs() {
    const text = fullLogText().split('\n\n===== P2P')[0]; // only own logs
    let payload = text;
    let gz = false;
    try {
      const z = await gzipB64(text);
      if (z && z.length < text.length) { payload = z; gz = true; }
    } catch (e) {
      log(`could not compress logs, sending as text: ${fmt(e)}`, 'warn');
    }
    const size = 12000;
    const total = Math.ceil(payload.length / size);
    for (let i = 0; i < total; i++) send({ t: 'logs', part: i, total, gz, text: payload.slice(i * size, (i + 1) * size) });
    log(`sent my logs to other device: ${text.length} chars${gz ? `, gzipped to ${payload.length}` : ''}, ${total} part(s)`);
  }
  async function receiveLogPart(m) {
    remoteLogParts[m.part] = m.text;
    if (remoteLogParts.filter((x) => x != null).length !== m.total) return;
    const joined = remoteLogParts.slice(0, m.total).join('');
    remoteLogParts.length = 0;
    try {
      remoteLogText = m.gz ? await gunzipB64(joined) : joined;
    } catch (e) {
      log(`could not unpack the other device's logs: ${fmt(e)}`, 'error');
      return;
    }
    log(`received other device's logs (${remoteLogText.length} chars, ${joined.length} over the link) — included when you press Copy logs`);
    $('pull-logs').textContent = 'Got other logs ✓ (refresh)';
  }

  // ---------- Traffic accounting ----------
  // Polls getStats (local only, sends nothing). App bytes = data channel payload. Wire bytes =
  // everything on the route incl. encryption/SCTP acks, plus estimated IP/UDP headers and ICE
  // keep-alive checks. When the route uses a relay, that is what counts towards the TURN quota.
  const traffic = { appUp: 0, appDown: 0, wireUp: 0, wireDown: 0, rateUp: 0, rateDown: 0, relay: false, sessionRelay: 0, monthRelay: 0, lastAt: 0, lastLogAt: 0, timer: null };
  function monthKey() {
    const d = new Date();
    return `p2pwt-relay-${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
  }
  try { traffic.monthRelay = +localStorage.getItem(monthKey()) || 0; } catch (e) { /* storage blocked */ }
  function fmtBytes(n) {
    if (!isFinite(n)) return '-';
    if (n < 1024) return `${Math.round(n)} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(2)} MB`;
  }
  async function pollTraffic() {
    const pc = conn && conn.peerConnection;
    if (!pc) return;
    let stats;
    try { stats = await pc.getStats(); } catch (e) { return; }
    const byId = {};
    let selId = null;
    let appUp = 0, appDown = 0, bytesUp = 0, bytesDown = 0, pktUp = 0, pktDown = 0;
    let stunUp = 0, stunDown = 0, tPktUp = 0, tPktDown = 0;
    stats.forEach((r) => {
      byId[r.id] = r;
      if (r.type === 'transport') {
        if (r.selectedCandidatePairId) selId = r.selectedCandidatePairId;
        tPktUp += r.packetsSent || 0;
        tPktDown += r.packetsReceived || 0;
      }
      if (r.type === 'data-channel') { appUp += r.bytesSent || 0; appDown += r.bytesReceived || 0; }
      if (r.type === 'candidate-pair') {
        bytesUp += r.bytesSent || 0;
        bytesDown += r.bytesReceived || 0;
        pktUp += r.packetsSent || 0;
        pktDown += r.packetsReceived || 0;
        stunUp += (r.requestsSent || 0) + (r.responsesSent || 0);
        stunDown += (r.requestsReceived || 0) + (r.responsesReceived || 0);
      }
    });
    const sel = selId && byId[selId];
    const lt = sel && byId[sel.localCandidateId] && byId[sel.localCandidateId].candidateType;
    const rt = sel && byId[sel.remoteCandidateId] && byId[sel.remoteCandidateId].candidateType;
    traffic.relay = lt === 'relay' || rt === 'relay';
    // Only the device whose OWN relay allocation carries the route counts it toward the quota;
    // if just the other device's relay is used, it counts there (avoids double counting).
    traffic.ownRelay = lt === 'relay';
    const oh = traffic.relay ? 36 : 28; // IPv4+UDP headers (+ TURN ChannelData header)
    const STUN = 120; // approx bytes per ICE check incl. headers
    const wireUp = bytesUp + Math.max(pktUp, tPktUp) * oh + stunUp * STUN;
    const wireDown = bytesDown + Math.max(pktDown, tPktDown) * oh + stunDown * STUN;
    const now = performance.now();
    if (traffic.lastAt) {
      const dt = (now - traffic.lastAt) / 1000;
      const dUp = Math.max(0, wireUp - traffic.wireUp);
      const dDown = Math.max(0, wireDown - traffic.wireDown);
      traffic.rateUp = dUp / dt;
      traffic.rateDown = dDown / dt;
      if (traffic.ownRelay) {
        traffic.sessionRelay += dUp + dDown;
        traffic.monthRelay += dUp + dDown;
        try { localStorage.setItem(monthKey(), String(Math.round(traffic.monthRelay))); } catch (e) { /* ignore */ }
      }
    }
    Object.assign(traffic, { appUp, appDown, wireUp, wireDown, lastAt: now });
    if (!traffic.lastLogAt || now - traffic.lastLogAt > 60000) {
      traffic.lastLogAt = now;
      logTraffic('periodic');
    }
  }
  function relayLabel() {
    if (!traffic.relay) return 'no';
    return traffic.ownRelay ? "YES (this device's TURN, counts toward quota)" : "YES (other device's TURN, counted there)";
  }
  function logTraffic(why) {
    log(`traffic (${why}): app ↑${fmtBytes(traffic.appUp)} ↓${fmtBytes(traffic.appDown)}, wire≈ ↑${fmtBytes(traffic.wireUp)} ↓${fmtBytes(traffic.wireDown)}, ` +
      `rate ↑${fmtBytes(traffic.rateUp)}/s ↓${fmtBytes(traffic.rateDown)}/s, relay=${relayLabel()}, ` +
      `my relay this session≈${fmtBytes(traffic.sessionRelay)}, my relay this month (this device)≈${fmtBytes(traffic.monthRelay)}${g.paused ? ', rally paused' : ''}`);
  }
  function startTraffic() {
    clearInterval(traffic.timer);
    traffic.timer = setInterval(pollTraffic, 2000);
    pollTraffic();
  }
  function stopTraffic(why) {
    if (!traffic.timer) return;
    clearInterval(traffic.timer);
    traffic.timer = null;
    logTraffic(why);
  }

  // ---------- RTT stats ----------
  const rtt = { last: null, srtt: null, min: Infinity, max: 0, jitter: 0, n: 0, hits: 0 };
  let route = '';
  function addRtt(v, src) {
    if (!(v >= 0) || v > 60000) return;
    if (rtt.last != null) rtt.jitter += (Math.abs(v - rtt.last) - rtt.jitter) / 8;
    rtt.last = v;
    rtt.srtt = rtt.srtt == null ? v : rtt.srtt + (v - rtt.srtt) / 8;
    rtt.min = Math.min(rtt.min, v);
    rtt.max = Math.max(rtt.max, v);
    rtt.n++;
    if (rtt.n <= 5 || rtt.n % 30 === 0) log(`rtt(${src}) ${v.toFixed(1)}ms avg=${rtt.srtt.toFixed(1)} min=${rtt.min.toFixed(1)} max=${rtt.max.toFixed(1)} jitter=${rtt.jitter.toFixed(1)} n=${rtt.n}`);
  }
  function renderStats() {
    if (diag.selected) route = routeName(diag.selected.local, diag.selected.remote);
    const f = (v) => (v == null || !isFinite(v) ? '-' : v.toFixed(1) + 'ms');
    $('stats').innerHTML = [
      `RTT now: ${f(rtt.last)}`,
      `RTT avg: ${f(rtt.srtt)}`,
      `min/max: ${f(rtt.min)} / ${f(rtt.max)}`,
      `jitter: ${f(rtt.jitter)}`,
      `rally hits: ${rtt.hits}`,
      `max real rally: ${rtt.srtt ? (1000 / rtt.srtt).toFixed(0) + ' hits/s' : '-'}`,
      `data≈ ↑${fmtBytes(traffic.wireUp)} ↓${fmtBytes(traffic.wireDown)}`,
      `rate ↑${fmtBytes(traffic.rateUp)}/s ↓${fmtBytes(traffic.rateDown)}/s`,
      `<span style="grid-column:1/-1">relay: ${relayLabel()} · my relay this session ≈ ${fmtBytes(traffic.sessionRelay)} · this month on this device ≈ ${fmtBytes(traffic.monthRelay)}</span>`,
      `<span style="grid-column:1/-1">route: ${route || '…'}</span>`,
    ].map((s) => (s.startsWith('<span') ? s : `<span>${s}</span>`)).join('');
  }

  // ---------- Ping-pong game ----------
  // Court is vertical: my paddle at the bottom, other device at the top.
  // Ball crossing time = slow-mo factor × measured one-way latency (RTT/2),
  // so a faster connection = a faster ball. Each crossing is a real message.
  const canvas = $('court');
  const ctx = canvas.getContext('2d');
  const W = 360;
  const H = 480;
  const PADDLE_W = 70;
  const PADDLE_H = 10;
  const BALL_R = 8;
  const Y_ME = H - 24;
  const Y_THEM = 24;
  let k = 100;
  $('k').addEventListener('input', (e) => {
    k = +e.target.value;
    $('k-val').textContent = `×${k}`;
  });
  $('k-val').textContent = `×${k}`;

  const g = {
    running: false,
    phase: 'idle', // idle | outgoing | waiting | incoming
    anim: null, // {x0,y0,x1,y1,start,dur}
    pending: null, // incoming hit not yet animated
    myX: 0.5,
    themX: 0.5,
    ball: { x: 0.5, y: Y_ME },
    seq: 0,
    sent: {}, // seq -> send time
    trail: [],
    waitingSince: 0,
    rally: 0,
    paused: false,
    pauseReason: '',
    held: null,
    rallyStartedAt: 0,
    logHits: 6, // log the first few hits each rally
    lastRecvAt: 0,
    phaseTimer: null,
    watchdogTimer: null,
    pingTimer: null,
    rafId: null,
  };

  const RALLY_LIMIT_MS = 3 * 60 * 1000; // auto-pause after 3 minutes so a forgotten tab can't burn TURN quota
  const PAUSED_DISCONNECT_MS = 10 * 60 * 1000; // even paused, ICE keep-alives cost ~120 B/s, so hang up after 10 min

  function crossingMs() {
    const oneWay = (rtt.srtt != null ? rtt.srtt : 50) / 2;
    return Math.max(250, Math.min(4000, oneWay * k));
  }

  function fitCanvas() {
    const dpr = window.devicePixelRatio || 1;
    canvas.width = W * dpr;
    canvas.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function pingBurst(n) {
    // RTT is measured by the rally itself; pings only bootstrap it (no background pings).
    let i = 0;
    const iv = setInterval(() => {
      send([MSG.PING, i, Math.round(performance.now() * 10) / 10]);
      if (++i >= n) clearInterval(iv);
    }, 60);
  }

  function startGame() {
    fitCanvas();
    g.running = true;
    g.paused = false;
    g.phase = role === 'host' ? 'serving' : 'waiting';
    g.waitingSince = performance.now();
    g.rallyStartedAt = performance.now();
    pingBurst(5);
    if (role === 'host') setTimeout(() => { if (g.running && !g.paused) hit(null, 0); }, 800);
    clearInterval(g.watchdogTimer);
    g.watchdogTimer = setInterval(watchdog, 1000);
    cancelAnimationFrame(g.rafId);
    g.rafId = requestAnimationFrame(frame);
    updatePauseUi();
  }
  function stopGame() {
    g.running = false;
    clearInterval(g.watchdogTimer);
    clearTimeout(g.phaseTimer);
    updatePauseUi();
  }

  function setPaused(p, reason, fromRemote = false) {
    if (!g.running || g.paused === p) return;
    g.paused = p;
    g.pauseReason = p ? reason : '';
    g.pausedAt = performance.now();
    log(`rally ${p ? 'PAUSED' : 'resumed'}${reason ? ` (${reason})` : ''}${fromRemote ? ' by the other device' : ''}`);
    if (!fromRemote) send([MSG.PAUSE, p ? 1 : 0, reason || '']);
    if (!p) {
      g.rallyStartedAt = performance.now();
      g.waitingSince = performance.now();
      pingBurst(2);
      if (g.phase === 'held' && g.held) {
        const h = g.held;
        g.held = null;
        hit(h.ack, h.holdBase + (performance.now() - h.since));
      } else if (role === 'host' && g.phase === 'serving') {
        hit(null, 0);
      }
    }
    updatePauseUi();
  }
  function updatePauseUi() {
    const b = $('pause');
    b.textContent = g.paused ? 'Resume rally' : 'Pause rally';
    b.disabled = !g.running;
    $('disconnect').disabled = !(conn && conn.open);
  }
  $('pause').addEventListener('click', () => setPaused(!g.paused, g.paused ? '' : 'paused by user'));
  $('disconnect').addEventListener('click', () => disconnect('disconnected by user'));
  document.addEventListener('visibilitychange', () => {
    if (!g.running) return;
    if (document.visibilityState === 'hidden' && !g.paused) {
      g.autoPausedHidden = true;
      setPaused(true, 'page hidden');
    } else if (document.visibilityState === 'visible' && g.autoPausedHidden && g.paused && g.pauseReason === 'page hidden') {
      g.autoPausedHidden = false;
      setPaused(false, '');
    }
  });

  function disconnect(why) {
    log(`${why}: closing the connection (frees any relay allocation)`);
    stopTraffic(why);
    stopGame();
    try { if (conn) conn.close(); } catch (e) { /* ignore */ }
    try { if (peer) peer.destroy(); } catch (e) { /* ignore */ }
    setStatus('disconnected', 'bad');
    updatePauseUi();
  }
  window.addEventListener('pagehide', () => {
    if (conn && conn.open) {
      try { conn.close(); } catch (e) { /* ignore */ }
    }
    try { if (peer) peer.destroy(); } catch (e) { /* ignore */ }
  });

  // Game logic runs on timers, not requestAnimationFrame: phones pause/throttle rAF when the
  // page is not in front, which used to stall the rally. rAF is only used for drawing.
  function hit(ackSeq, hold) {
    if (g.paused) {
      // keep the ball on my paddle; nothing is sent while paused
      g.phase = 'held';
      g.held = { ack: ackSeq, holdBase: hold || 0, since: performance.now() };
      return;
    }
    const seq = ++g.seq;
    const to = 0.1 + Math.random() * 0.8;
    const from = g.ball.x;
    g.sent[seq] = performance.now();
    send([MSG.HIT, g.rally, seq, ackSeq == null ? -1 : ackSeq, Math.round(hold || 0), Math.round(from * 1000), Math.round(to * 1000)]);
    if (g.logHits > 0) { g.logHits--; log(`rally ${g.rally}: sent hit #${seq} (ack #${ackSeq ?? '-'}, held ${Math.round(hold || 0)}ms)`); }
    g.phase = 'outgoing';
    const dur = crossingMs();
    g.anim = { x0: from, y0: Y_ME, x1: to, y1: Y_THEM, start: performance.now(), dur };
    clearTimeout(g.phaseTimer);
    g.phaseTimer = setTimeout(outgoingDone, dur);
  }

  function outgoingDone() {
    if (g.anim) { g.ball.x = g.anim.x1; g.ball.y = g.anim.y1; }
    g.anim = null;
    g.phase = 'waiting';
    g.waitingSince = performance.now();
    if (g.pending) startIncoming();
  }

  function onHit(m) {
    const now = performance.now();
    const r = m.rally || 0;
    if (r < g.rally) return; // stale ball from before a re-serve
    if (r > g.rally) {
      // other side re-served: drop whatever we were doing
      g.rally = r;
      g.pending = null;
      if (g.phase === 'incoming') { clearTimeout(g.phaseTimer); g.phase = 'waiting'; }
    }
    g.lastRecvAt = now;
    if (m.ack != null && g.sent[m.ack] != null) {
      addRtt(now - g.sent[m.ack] - (m.hold || 0), 'rally');
      delete g.sent[m.ack];
    }
    if (g.logHits > 0) { g.logHits--; log(`rally ${r}: got hit #${m.seq} (ack #${m.ack ?? '-'}) while ${g.phase}`); }
    rtt.hits++;
    // mirror: their left is my right
    g.pending = { from: 1 - m.from, to: 1 - m.to, recvAt: now, seq: m.seq };
    if (g.phase !== 'outgoing') startIncoming();
  }

  function startIncoming() {
    const p = g.pending;
    if (!p) return;
    g.phase = 'incoming';
    const dur = crossingMs();
    g.anim = { x0: p.from, y0: Y_THEM, x1: p.to, y1: Y_ME, start: performance.now(), dur, seq: p.seq, recvAt: p.recvAt };
    g.pending = null;
    clearTimeout(g.phaseTimer);
    g.phaseTimer = setTimeout(incomingDone, dur);
  }

  function incomingDone() {
    const a = g.anim;
    if (!a) return;
    g.ball.x = a.x1;
    g.ball.y = a.y1;
    g.anim = null;
    rtt.hits++;
    if (g.running) hit(a.seq, performance.now() - a.recvAt);
    else g.phase = 'idle';
  }

  // host watchdog: re-serve (new rally id) if the ball never comes back
  function watchdog() {
    if (!g.running) return;
    if (g.paused) {
      if (performance.now() - g.pausedAt > PAUSED_DISCONNECT_MS) disconnect('paused for 10 minutes');
      return;
    }
    if (performance.now() - g.rallyStartedAt > RALLY_LIMIT_MS) {
      setPaused(true, '3 minute limit, tap Resume');
      return;
    }
    if (role !== 'host' || g.phase !== 'waiting') return;
    const waited = performance.now() - g.waitingSince;
    if (waited > 6000) {
      log(`ball did not come back within ${Math.round(waited)}ms — re-serving. state: rally=${g.rally} lastSent=#${g.seq} ` +
        `lastRecv=${g.lastRecvAt ? Math.round(performance.now() - g.lastRecvAt) + 'ms ago' : 'never'} page=${document.visibilityState} srtt=${rtt.srtt?.toFixed(1)}`, 'warn');
      g.rally++;
      g.logHits = 4;
      g.ball.y = Y_ME;
      hit(null, 0);
    }
  }

  function frame() {
    g.rafId = requestAnimationFrame(frame);
    const now = performance.now();
    if (g.anim) {
      const a = g.anim;
      const t = Math.max(0, Math.min(1, (now - a.start) / a.dur));
      g.ball.x = a.x0 + (a.x1 - a.x0) * t;
      g.ball.y = a.y0 + (a.y1 - a.y0) * t;
    }
    // paddles track the ball's destination
    const targetMe = g.phase === 'incoming' && g.anim ? g.anim.x1 : g.ball.y > H / 2 ? g.ball.x : g.myX;
    const targetThem = g.phase === 'outgoing' && g.anim ? g.anim.x1 : g.ball.y < H / 2 ? g.ball.x : g.themX;
    g.myX += (targetMe - g.myX) * 0.25;
    g.themX += (targetThem - g.themX) * 0.25;
    g.trail.push({ x: g.ball.x, y: g.ball.y });
    if (g.trail.length > 10) g.trail.shift();
    draw();
    if (Math.floor(now / 250) !== g.lastStats) {
      g.lastStats = Math.floor(now / 250);
      renderStats();
    }
  }

  function draw() {
    ctx.clearRect(0, 0, W, H);
    ctx.fillStyle = '#0f3d2e';
    ctx.fillRect(0, 0, W, H);
    ctx.strokeStyle = 'rgba(215,245,230,0.5)';
    ctx.lineWidth = 2;
    ctx.strokeRect(6, 6, W - 12, H - 12);
    ctx.setLineDash([8, 8]);
    ctx.beginPath();
    ctx.moveTo(6, H / 2);
    ctx.lineTo(W - 6, H / 2);
    ctx.stroke();
    ctx.setLineDash([]);
    // labels
    ctx.fillStyle = 'rgba(215,245,230,0.55)';
    ctx.font = '12px system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('other device', W / 2, Y_THEM + 26);
    ctx.fillText('you', W / 2, Y_ME - 16);
    ctx.font = 'bold 34px system-ui, sans-serif';
    ctx.fillStyle = 'rgba(215,245,230,0.18)';
    ctx.fillText(rtt.srtt != null ? `${rtt.srtt.toFixed(1)} ms` : '…', W / 2, H / 2 - 12);
    ctx.font = '12px system-ui, sans-serif';
    ctx.fillText(`round trip · ball ×${k} slow-mo`, W / 2, H / 2 + 22);
    // paddles
    ctx.fillStyle = '#f8fafc';
    ctx.fillRect(g.themX * W - PADDLE_W / 2, Y_THEM - PADDLE_H / 2, PADDLE_W, PADDLE_H);
    ctx.fillStyle = '#93c5fd';
    ctx.fillRect(g.myX * W - PADDLE_W / 2, Y_ME - PADDLE_H / 2, PADDLE_W, PADDLE_H);
    // trail + ball
    g.trail.forEach((p, i) => {
      ctx.fillStyle = `rgba(253,224,71,${(i + 1) / g.trail.length * 0.35})`;
      ctx.beginPath();
      ctx.arc(p.x * W, p.y, BALL_R * (i + 1) / g.trail.length, 0, Math.PI * 2);
      ctx.fill();
    });
    ctx.fillStyle = '#fde047';
    ctx.beginPath();
    ctx.arc(g.ball.x * W, g.ball.y, BALL_R, 0, Math.PI * 2);
    ctx.fill();
    if (g.paused || !g.running) {
      ctx.fillStyle = 'rgba(0,0,0,0.5)';
      ctx.fillRect(0, H / 2 - 40, W, 80);
      ctx.fillStyle = '#f8fafc';
      ctx.textAlign = 'center';
      ctx.font = 'bold 20px system-ui, sans-serif';
      ctx.fillText(g.running ? 'PAUSED' : 'DISCONNECTED', W / 2, H / 2 - 6);
      ctx.font = '12px system-ui, sans-serif';
      ctx.fillText(g.running ? `${g.pauseReason || ''} · no rally data being sent` : 'no data being sent', W / 2, H / 2 + 18);
    }
  }

  start();
})();
