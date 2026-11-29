import { parseInput } from './parse.js';
import { diagnose, WARN_DAYS, CRIT_DAYS, DAY } from './diagnose.js';
import { diagnoseMail, MAIL_CHIPS } from './maildiag.js';
import DICT from 'virtual:dict'; // resolved at build time to ./i18n/<lang>.js (one language per bundle)

const API = 'https://ssl-checker-api.6u.workers.dev';
const CONCURRENCY = 4;
const STORE_KEY = 'sslchk:q';
const MAIL_KEY = 'sslchk:mail';
const SAMPLE = 'www.digicert.com\ngithub.com\nexpired.badssl.com\nwrong.host.badssl.com\nincomplete-chain.badssl.com\nrevoked.badssl.com\nself-signed.badssl.com';

const LOCALE = document.documentElement.dataset.locale || 'ja-JP';
const t = (key, params) => {
  let s = DICT[key] ?? key;
  if (params) s = s.replace(/\{(\w+)\}/g, (_, k) => (params[k] ?? ''));
  return s;
};
const $ = (s) => document.getElementById(s);
const els = {
  form: $('f'), q: $('q'), detect: $('detect'), go: $('go'), sample: $('sample'), clear: $('clear'),
  results: $('results'), status: $('status'), progress: $('progress'), filters: $('filters'),
  mailOpt: $('mailopt'), sort: $('sort'), list: $('list'), recheck: $('recheck'), share: $('share'), exportMenu: $('export'),
  tpl: $('tpl-card'),
};

/** @type {Map<string, {host:string, idx:number, state:'loading'|'done', data?:object, dx?:object, error?:string, el:HTMLElement}>} */
let items = new Map();
let filter = 'all';
let runId = 0;
let runCtrl = null;
let running = false;

const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* private mode */ } },
};

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k instanceof Node ? k : String(k));
  return e;
}

const fmtDate = (iso) => {
  const d = new Date(iso);
  return Number.isNaN(+d) ? '-' : d.toLocaleDateString(LOCALE, { year: 'numeric', month: 'short', day: 'numeric' });
};
const fmtDateTime = (iso) => new Date(iso).toLocaleString(LOCALE);

// ---------- input ----------
function updateDetect() {
  const v = els.q.value;
  if (!v.trim()) { els.detect.textContent = t('in.hint'); return null; }
  const p = parseInput(v);
  els.detect.textContent = '';
  if (!p.hosts.length) { els.detect.textContent = t('in.none'); return p; }
  els.detect.append(el('b', { text: t('in.detected', { n: p.hosts.length }) }));
  if (p.mode === 'extract') els.detect.append(' ', t('in.mode.extract'));
  if (p.truncated) els.detect.append(' ', t('in.truncated', { n: p.truncated }));
  els.detect.append(': ', p.hosts.slice(0, 6).join(', ') + (p.hosts.length > 6 ? ' …' : ''));
  return p;
}

let detectTimer;
els.q.addEventListener('input', () => {
  clearTimeout(detectTimer);
  detectTimer = setTimeout(() => { updateDetect(); store.set(STORE_KEY, els.q.value.slice(0, 20000)); }, 150);
});
els.q.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); els.form.requestSubmit(); }
});
els.sample.addEventListener('click', () => { els.q.value = SAMPLE; updateDetect(); store.set(STORE_KEY, SAMPLE); els.q.focus(); });
els.clear.addEventListener('click', () => { els.q.value = ''; updateDetect(); store.set(STORE_KEY, ''); els.q.focus(); });
els.form.addEventListener('submit', (e) => { e.preventDefault(); if (!running) run(); });

// ---------- checking ----------
const sleep = (ms, signal) => new Promise((resolve, reject) => {
  const id = setTimeout(resolve, ms);
  signal.addEventListener('abort', () => { clearTimeout(id); reject(signal.reason); }, { once: true });
});

async function fetchApi(path, signalRun, signal) {
  for (let attempt = 0; attempt < 3; attempt++) {
    let res;
    try {
      res = await fetch(`${API}${path}`, { signal: AbortSignal.any ? AbortSignal.any([signal, AbortSignal.timeout(45000)]) : signal });
    } catch (e) {
      if (signal.aborted) return null;
      if (!navigator.onLine) throw new Error(t('err.offline'));
      if (attempt < 1) continue;
      throw new Error(t('err.api', { detail: e.name === 'TimeoutError' ? 'timeout' : (e.message || 'network') }));
    }
    if (signalRun !== runId) return null;
    if (res.status === 429) {
      const wait = Math.min(60, +res.headers.get('retry-after') || 20);
      if (attempt < 2) {
        try { await sleep(wait * 1000, signal); } catch { return null; }
        if (signalRun !== runId) return null;
        continue;
      }
      throw new Error(t('err.rate'));
    }
    if (res.status === 400) throw new Error(t('err.invalid'));
    if (!res.ok) throw new Error(t('err.api', { detail: `HTTP ${res.status}` }));
    try { return await res.json(); } catch { throw new Error(t('err.api', { detail: 'invalid response' })); }
  }
  throw new Error(t('err.rate'));
}

async function run(hostsOverride) {
  const p = hostsOverride ? { hosts: hostsOverride } : updateDetect();
  if (!p || !p.hosts.length) { els.q.focus(); return; }
  const my = ++runId;
  if (runCtrl) runCtrl.abort();
  runCtrl = new AbortController();
  const signal = runCtrl.signal;
  running = true;
  els.recheck.disabled = true;
  mailCache = new Map();
  items = new Map();
  els.list.textContent = '';
  els.results.hidden = false;
  filter = 'all';
  p.hosts.forEach((host, idx) => {
    const it = { host, idx, state: 'loading', el: makeCard(host) };
    items.set(host, it);
    els.list.append(it.el);
    render(it);
  });
  els.go.disabled = true;
  updateUrl(p.hosts);
  updateSummary();
  if (!hostsOverride) els.results.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });

  const queue = [...items.values()];
  const worker = async () => {
    while (queue.length && my === runId) {
      const it = queue.shift();
      await checkOne(it, my, signal);
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, queue.length) }, worker));
  if (my === runId) {
    running = false;
    els.go.disabled = false;
    els.recheck.disabled = false;
    updateSummary();
  }
}

const mailEnabled = () => els.mailOpt && els.mailOpt.checked;
const isIpHost = (h) => /^\d+\.\d+\.\d+\.\d+(:\d+)?$/.test(h);

// Same rule as the API (worker/src/index.js): DNS labels, at most 3.
const SELECTOR_RE = /^[a-z0-9](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_-]{1,63}){0,2}$/;
let mailCache = new Map(); // per run: "example.com" → Promise (www.example.com and example.com share one request)

async function checkMailFor(it, my, signal, selector) {
  const host = it.host.replace(/:\d+$/, '');
  if (isIpHost(host)) { it.mail = null; renderMail(it); return; }
  if (selector !== undefined) it.mailSelector = selector;
  const sel = it.mailSelector || '';
  const token = (it.mailToken || 0) + 1;
  it.mailToken = token;
  it.mail = { state: 'loading', selector: sel };
  renderMail(it);
  const key = sel ? null : host.replace(/^www\./, '');
  try {
    let p = key && mailCache.get(key);
    if (!p) {
      p = fetchApi(`/mail?domain=${encodeURIComponent(host)}${sel ? `&selector=${encodeURIComponent(sel)}` : ''}`, my, signal);
      if (key) { mailCache.set(key, p); p.catch(() => mailCache.delete(key)); }
    }
    const data = await p;
    if (my !== runId || token !== it.mailToken || !data) return;
    it.mail = { state: 'done', data, dx: diagnoseMail(data), selector: sel };
  } catch (e) {
    if (my !== runId || token !== it.mailToken) return;
    it.mail = { state: 'error', error: e.message };
  }
  renderMail(it);
}

async function checkOne(it, my, signal = runCtrl.signal) {
  if (it.state === 'loading' && it.started) return; // already in flight
  it.state = 'loading'; it.started = true; it.error = null; render(it); updateSummary();
  const mailTask = mailEnabled() ? checkMailFor(it, my, signal) : (it.mail = null, renderMail(it), null);
  try {
    const data = await fetchApi(`/check?host=${encodeURIComponent(it.host)}`, my, signal);
    if (my !== runId || !data) return;
    it.data = data;
    it.dx = diagnose(data);
  } catch (e) {
    if (my !== runId) return;
    it.error = e.message;
  }
  it.state = 'done';
  it.started = false;
  render(it);
  updateSummary();
  await mailTask;
}

const CHIP_ICON = { ok: '✓', warn: '!', error: '✕', info: '–', na: '–', loading: '…' };
/** Mail chips on the card (MX / SPF / DKIM / DMARC) + refresh an open details panel. */
function renderMail(it) {
  const main = it.el.querySelector('.main');
  let ul = main.querySelector('.mchips');
  if (!it.mail) { if (ul) ul.remove(); }
  else {
    if (!ul) { ul = el('ul', { class: 'mchips', 'aria-label': t('mail.h') }); main.append(ul); }
    ul.textContent = '';
    const m = it.mail;
    for (const id of MAIL_CHIPS) {
      const lvl = m.state === 'done' ? m.dx.chips[id] : (m.state === 'loading' ? 'loading' : 'error');
      const label = id.toUpperCase();
      ul.append(el('li', { class: lvl, title: m.state === 'error' ? m.error : null },
        el('span', { 'aria-hidden': 'true', text: CHIP_ICON[lvl] || '' }), label,
        el('span', { class: 'vh', text: `: ${lvl === 'loading' ? t('mail.loading') : (lvl === 'na' ? '-' : t(lvl === 'info' ? 'lvl.info' : `sum.${lvl}`))}` })));
    }
  }
  const d = it.el.querySelector('.detail');
  if (!d.hidden && it.state !== 'loading') renderDetail(it, d);
}

// ---------- rendering ----------
function makeCard(host) {
  const li = els.tpl.content.firstElementChild.cloneNode(true);
  li.querySelector('.host').textContent = host;
  const btn = li.querySelector('.more');
  const id = `d-${Math.random().toString(36).slice(2, 9)}`;
  li.querySelector('.detail').id = id;
  btn.setAttribute('aria-controls', id);
  btn.querySelector('.vh').textContent = `${t('act.details')}: ${host}`;
  btn.addEventListener('click', () => {
    const open = btn.getAttribute('aria-expanded') !== 'true';
    btn.setAttribute('aria-expanded', String(open));
    const d = li.querySelector('.detail');
    d.hidden = !open;
    if (open) renderDetail(items.get(host), d);
  });
  return li;
}

function levelOf(it) {
  if (it.state === 'loading') return 'loading';
  if (it.error) return 'error';
  return it.dx.level;
}

function render(it) {
  const li = it.el;
  const lvl = levelOf(it);
  li.className = `item ${lvl}`;
  const ring = li.querySelector('.ring');
  const b = ring.querySelector('b');
  const small = ring.querySelector('small');
  const arc = ring.querySelector('.arc');
  const verdict = li.querySelector('.verdict');
  const meta = li.querySelector('.meta');
  meta.textContent = '';
  verdict.textContent = '';

  if (lvl === 'loading') {
    b.textContent = ''; small.textContent = '';
    verdict.textContent = t('st.checking');
    arc.style.strokeDashoffset = '';
    const dl = li.querySelector('.detail');
    if (!dl.hidden) renderDetail(it, dl);
    return;
  }
  if (it.error) {
    b.textContent = '!'; small.textContent = '';
    arc.style.strokeDashoffset = '0';
    verdict.textContent = it.error;
    return;
  }
  const { dx, data } = it;
  const leaf = data.chain && data.chain[0];
  const days = dx.days;
  if (days === null) {
    b.textContent = t('days.na'); small.textContent = '';
    arc.style.strokeDashoffset = dx.level === 'error' ? '0' : '119.38';
  } else {
    b.textContent = String(days < 0 ? 0 : days);
    small.textContent = t('days.unit');
    const total = Math.max(1, (Date.parse(leaf.notAfter) - Date.parse(leaf.notBefore)) / DAY);
    const frac = Math.min(1, Math.max(0, days / total));
    arc.style.strokeDashoffset = String(119.38 * (1 - frac));
  }
  verdict.append(t(dx.headline));
  if (days !== null && days > WARN_DAYS) verdict.append(el('span', { class: 'vh', text: ` (${t('days.sr', { n: days })})` }));
  if (days !== null && days < 0) verdict.append(el('span', { class: 'badge error', text: t('badge.expired') }));
  else if (days !== null && days <= WARN_DAYS) verdict.append(el('span', { class: `badge ${days <= CRIT_DAYS ? 'error' : 'warn'}`, text: t('days.left', { n: days }) }));

  if (leaf) {
    const parts = [];
    parts.push(`${t('card.expires')}: ${fmtDate(leaf.notAfter)}`);
    const iss = leaf.issuer?.O || leaf.issuer?.CN;
    if (iss) parts.push(`${t('card.issuer')}: ${iss}`);
    if (leaf.fromCT) parts.push(t('card.estimate'));
    meta.textContent = parts.join(' · ');
  }
  if (dx.domainExpires) {
    const dd = dx.domainDays;
    const txt = `${t('card.domain')}: ${fmtDate(dx.domainExpires)}`;
    if (meta.textContent) meta.append(document.createElement('br'));
    meta.append(dd !== null && dd <= WARN_DAYS ? el('strong', { class: dd < 0 || dd <= CRIT_DAYS ? 'dom-crit' : 'dom-warn', text: `${txt} (${t('days.left', { n: Math.max(0, dd) })})` }) : txt);
  }
  if (dx.chromeError) {
    meta.append(document.createElement('br'), el('span', { class: 'code', text: dx.chromeError }));
  }
  // Keep open detail panels fresh after a re-check.
  const d = li.querySelector('.detail');
  if (!d.hidden) renderDetail(it, d);
}

const ICON = { ok: '✓', warn: '!', error: '✕', info: 'i' };

function checkText(c) {
  const p = { ...(c.params || {}) };
  if (p.date) p.date = fmtDate(p.date);
  if (c.key === 'chain.incomplete') p.missing = p.missing ? ` (${p.missing})` : '';
  if (c.key === 'dns.ok' && p.cname) p.ips = `${p.ips} (CNAME: ${p.cname})`;
  return t(c.key, p);
}

function kv(rows) {
  const dl = el('dl', { class: 'kv' });
  for (const [k, v] of rows) if (v != null && v !== '') dl.append(el('dt', { text: k }), el('dd', { text: v }));
  return dl;
}

function renderDetail(it, box) {
  box.textContent = '';
  if (!it || it.state === 'loading') { box.append(el('p', { text: t('st.checking') })); return; }
  if (it.error) { box.append(el('p', { text: it.error })); appendActions(it, box); return; }
  const { dx, data } = it;
  const ul = el('ul', { class: 'checks' });
  for (const c of dx.checks) {
    ul.append(el('li', null, el('span', { class: `ic ${c.level}`, 'aria-hidden': 'true', text: ICON[c.level] }),
      el('span', null, el('span', { class: 'vh', text: `${t(c.level === 'info' ? 'lvl.info' : `sum.${c.level}`)}: ` }), checkText(c))));
  }
  box.append(ul);

  const dom = data.domain;
  const del = data.delegation;
  if (dom || del) {
    const nsLine = (del?.servers || []).map((x) => `${x.name} [${x.status === 'ok' ? `OK, SOA ${x.serial}` : x.status}]`).join('\n');
    const rows = [
      [t('d.domain'), dom?.domain || del?.domain],
      [t('d.registrar'), dom?.registrar],
      [t('d.created'), dom?.created ? fmtDate(dom.created) : ''],
      [t('d.domExpires'), dom?.expires ? fmtDate(dom.expires) : ''],
      [t('d.domStatus'), (dom?.statuses || []).join(', ')],
      [t('d.dnssec'), dom?.dnssec == null ? (data.dns?.ad ? t('d.yes') : '') : t(dom.dnssec ? 'd.yes' : 'd.no')],
      [t('d.nsRegistry'), nsLine || (dom?.nameservers || []).join('\n')],
      [t('d.nsDns'), (del?.dnsNs || []).join('\n')],
      [t('d.source'), dom ? (dom.source === 'whois' ? `WHOIS (${dom.server})` : dom.source === 'rdap' ? 'RDAP' : (dom.error || '')) : ''],
    ];
    box.append(el('ol', { class: 'chain', 'aria-label': t('d.domain') }, el('li', null, el('h4', { text: t('d.domain') }), kv(rows))));
  }

  const chain = data.chain || [];
  if (chain.length) {
    const ol = el('ol', { class: 'chain', 'aria-label': t('d.chain') });
    chain.forEach((c, i) => {
      const role = i === 0 ? t('d.server') : (c.selfIssued ? t('d.root') : t('d.inter'));
      const rows = [
        [t('d.subject'), c.subjectString],
        [t('d.issuer'), c.issuerString],
        [t('d.valid'), `${fmtDateTime(c.notBefore)} – ${fmtDateTime(c.notAfter)}`],
      ];
      if (i === 0) {
        rows.push([t('d.sans'), (c.sans || []).join(', ')]);
        if (c.policy) rows.push([t('d.type'), c.policy]);
      }
      rows.push(
        [t('d.serial'), c.serial],
        [t('d.key'), c.keyType ? `${c.keyType}${c.keyBits ? ` ${c.keyBits} bit` : ''}` : ''],
        [t('d.sig'), c.sigAlg],
        [t('d.sha1'), c.sha1],
        [t('d.sha256'), c.sha256],
      );
      ol.append(el('li', null, el('h4', { text: role + (c.fromCT ? ` · ${t('card.estimate')} (${c.fromCT})` : '') }), kv(rows)));
    });
    box.append(ol);
  }

  const rev = data.revocation || {};
  const extra = [
    [t('d.ocspStaple'), rev.staple?.status],
    [t('d.ocsp'), rev.ocsp?.status],
    [t('d.crl'), rev.crl?.status],
    [t('d.reneg'), data.tls?.ok ? t(data.tls.secureRenegotiation ? 'd.yes' : 'd.no') : ''],
    ['HSTS', data.https?.hsts || ''],
    ['Server', data.https?.server || ''],
    [t('d.checked'), fmtDateTime(data.checkedAt)],
    [t('d.ms'), data.ms != null ? `${data.ms} ms` : ''],
  ];
  box.append(el('div', { class: 'chain' }, el('div', { style: 'background:var(--sf2);border-radius:14px;padding:10px 12px;font-size:13px' }, kv(extra))));
  appendMail(it, box);
  appendActions(it, box);
}

function checkList(list) {
  const ul = el('ul', { class: 'checks' });
  for (const c of list) {
    ul.append(el('li', null, el('span', { class: `ic ${c.level}`, 'aria-hidden': 'true', text: ICON[c.level] }),
      el('span', null, el('span', { class: 'vh', text: `${t(c.level === 'info' ? 'lvl.info' : `sum.${c.level}`)}: ` }), checkText(c))));
  }
  return ul;
}

function appendMail(it, box) {
  const m = it.mail;
  if (!m) return;
  const sec = el('section', { class: 'mailbox', 'aria-label': t('mail.h') });
  sec.append(el('h4', { class: 'mailh' }, el('span', { text: t('mail.h') }), m.data ? el('span', { text: t('mail.domain', { domain: m.data.domain }) }) : null));
  if (m.state === 'loading') sec.append(el('p', { text: t('mail.loading') }));
  else if (m.state === 'error') sec.append(el('p', { text: t('mail.error', { detail: m.error }) }));
  else {
    sec.append(checkList(m.dx.checks));
    const form = el('form', { class: 'selform' });
    const input = el('input', { type: 'text', name: 'selector', placeholder: 'selector', 'aria-label': t('dkim.selectorLabel'), autocomplete: 'off', spellcheck: 'false', maxlength: '63' });
    if (m.selector) input.value = m.selector;
    form.append(el('label', { class: 'vh', text: t('dkim.selectorLabel') }), el('span', { style: 'font-size:13px;color:var(--mu)', text: `${t('dkim.selectorLabel')}:` }), input,
      el('button', { type: 'submit', class: 'btn text sm', text: t('dkim.selectorBtn') }));
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const v = input.value.trim().toLowerCase();
      if (SELECTOR_RE.test(v)) {
        checkMailFor(it, runId, runCtrl ? runCtrl.signal : new AbortController().signal, v);
      } else {
        input.setCustomValidity('a-z 0-9 . _ -');
        input.reportValidity();
        setTimeout(() => input.setCustomValidity(''), 2000);
      }
    });
    sec.append(form);
  }
  box.append(el('div', { class: 'chain' }, el('div', { style: 'background:var(--sf2);border-radius:14px;padding:10px 12px' }, sec)));
}

function appendActions(it, box) {
  const recheck = el('button', { type: 'button', class: 'btn text sm', text: t('act.recheck') });
  recheck.addEventListener('click', () => { if (!it.started) checkOne(it, runId); });
  const copy = el('button', { type: 'button', class: 'btn text sm', text: t('act.copyJson') });
  copy.addEventListener('click', () => copyText(JSON.stringify(itemJson(it), null, 2)));
  box.append(el('div', { class: 'dactions' },
    recheck, copy,
    el('a', { href: `https://${it.host}/`, target: '_blank', rel: 'noopener noreferrer', text: t('act.open') })));
}

// ---------- summary / filters / sorting ----------
function counts() {
  const c = { all: 0, ok: 0, warn: 0, error: 0, loading: 0 };
  for (const it of items.values()) { c.all++; c[levelOf(it)]++; }
  return c;
}

function updateSummary() {
  const c = counts();
  const done = c.all - c.loading;
  els.progress.hidden = c.loading === 0;
  els.progress.firstElementChild.style.width = `${c.all ? (done / c.all) * 100 : 0}%`;
  els.status.textContent = c.loading ? `${t('st.checking')} ${t('st.progress', { done, n: c.all })}` : t('st.done', { n: c.all });
  if (!els.filters.firstChild) {
    for (const k of ['all', 'ok', 'warn', 'error']) {
      const b = el('button', { type: 'button', class: `chip ${k}`, 'data-k': k }, t(`sum.${k}`), ' ', el('i'));
      b.addEventListener('click', () => { filter = k; updateSummary(); });
      els.filters.append(b);
    }
  }
  for (const b of els.filters.children) {
    b.setAttribute('aria-pressed', String(filter === b.dataset.k));
    b.querySelector('i').textContent = String(c[b.dataset.k]);
  }
  applyView();
}

const SEV = { error: 0, warn: 1, loading: 2, ok: 3 };
function applyView() {
  const arr = [...items.values()];
  const mode = els.sort.value;
  arr.sort((a, b) => {
    if (mode === 'days') {
      const da = a.dx?.days ?? (a.error || a.dx ? -1e9 : 1e9);
      const db = b.dx?.days ?? (b.error || b.dx ? -1e9 : 1e9);
      return da - db || a.idx - b.idx;
    }
    if (mode === 'status') return SEV[levelOf(a)] - SEV[levelOf(b)] || (a.dx?.days ?? 1e9) - (b.dx?.days ?? 1e9) || a.idx - b.idx;
    return a.idx - b.idx;
  });
  const current = [...els.list.children];
  const changed = arr.some((it, i) => current[i] !== it.el);
  for (const it of arr) {
    it.el.hidden = !(filter === 'all' || levelOf(it) === filter);
    if (changed) els.list.append(it.el); // only move nodes when the order really changed (keeps keyboard focus)
  }
}
els.sort.addEventListener('change', applyView);
els.recheck.addEventListener('click', () => { const hosts = [...items.keys()]; if (hosts.length && !running) run(hosts); });

function toast(msg) {
  const d = el('div', { class: 'toast', role: 'status', text: msg });
  document.body.append(d);
  setTimeout(() => d.remove(), 2000);
}

function shareUrl(hosts) {
  const u = new URL(location.href);
  u.search = '';
  u.hash = '';
  u.searchParams.set('d', hosts.join(','));
  return u.toString();
}
function updateUrl(hosts) {
  try { history.replaceState(null, '', shareUrl(hosts)); } catch { /* ignore */ }
  const search = new URL(shareUrl(hosts)).search;
  for (const a of document.querySelectorAll('.langmenu a')) { const u = new URL(a.href); u.search = search; a.href = u.toString(); }
}

els.share.addEventListener('click', async () => {
  const url = shareUrl([...items.keys()]);
  try {
    if (navigator.share && matchMedia('(pointer: coarse)').matches) await navigator.share({ title: 'SSL Checker', url });
    else { await navigator.clipboard.writeText(url); toast(t('act.copied')); }
  } catch { /* user cancelled */ }
});

const csvCell = (v) => {
  let s = String(v ?? '');
  if (typeof v !== 'number' && /^[=+\-@\t\r]/.test(s)) s = `'${s}`; // CSV formula injection guard
  return `"${s.replace(/"/g, '""')}"`;
};
const sortedItems = () => [...items.values()].sort((a, b) => a.idx - b.idx);

function buildCsv() {
  const head = ['host', 'status', 'days_left', 'not_after', 'issuer', 'chrome_error', 'summary', 'source', 'domain', 'domain_expires', 'domain_days_left', 'domain_status', 'registrar', 'details', 'mail_domain', 'mail_status', 'mx', 'spf', 'dkim', 'dmarc', 'mail_issues'];
  const rows = [head.map(csvCell).join(',')];
  for (const it of sortedItems()) {
    const leaf = it.data?.chain?.[0];
    rows.push([
      it.host, levelOf(it), it.dx?.days ?? '', leaf?.notAfter || '', leaf?.issuer?.O || leaf?.issuer?.CN || '',
      it.dx?.chromeError || '', it.error || (it.dx ? t(it.dx.headline) : ''), leaf?.fromCT ? 'ct' : (leaf ? 'tls' : ''),
      it.data?.domain?.domain || '', it.data?.domain?.expires || '', it.dx?.domainDays ?? '', (it.data?.domain?.statuses || []).join(' '), it.data?.domain?.registrar || '',
      (it.dx?.checks || []).filter((c) => c.level !== 'ok').map((c) => `[${c.level}] ${checkText(c)}`).join(' / '),
      ...(it.mail?.state === 'done'
        ? [it.mail.data.domain, it.mail.dx.level, ...MAIL_CHIPS.map((k) => it.mail.dx.chips[k]),
          it.mail.dx.checks.filter((c) => c.level === 'warn' || c.level === 'error').map((c) => `[${c.level}] ${checkText(c)}`).join(' / ')]
        : ['', it.mail?.state === 'error' ? 'error' : '', '', '', '', '', it.mail?.error || '']),
    ].map(csvCell).join(','));
  }
  return rows.join('\r\n');
}

/** One result as a self-contained JSON object: verdict, readable checks, and the raw API data. */
function itemJson(it) {
  const leaf = it.data?.chain?.[0];
  const dom = it.data?.domain;
  return {
    host: it.host,
    status: levelOf(it),
    verdict: it.error || (it.dx ? t(it.dx.headline) : null),
    chromeError: it.dx?.chromeError || null,
    certificate: leaf ? {
      daysLeft: it.dx?.days ?? null, notBefore: leaf.notBefore, notAfter: leaf.notAfter,
      subject: leaf.subjectString, issuer: leaf.issuerString, sans: leaf.sans, estimatedFromCT: !!leaf.fromCT,
    } : null,
    domain: dom ? {
      name: dom.domain, registered: dom.registered, registrar: dom.registrar || null, expires: dom.expires || null,
      daysLeft: it.dx?.domainDays ?? null, statuses: dom.statuses || [], source: dom.source || null,
    } : null,
    checks: (it.dx?.checks || []).map((c) => ({ id: c.id, level: c.level, message: checkText(c) })),
    mail: it.mail?.state === 'done' ? {
      domain: it.mail.data.domain,
      status: it.mail.dx.level,
      summary: it.mail.dx.chips,
      checks: it.mail.dx.checks.map((c) => ({ id: c.id, level: c.level, message: checkText(c) })),
      raw: it.mail.data,
    } : (it.mail?.state === 'error' ? { error: it.mail.error } : null),
    raw: it.data || null,
  };
}

function buildJson() {
  return JSON.stringify({
    tool: 'SSL Checker',
    generatedAt: new Date().toISOString(),
    shareUrl: shareUrl([...items.keys()]),
    results: sortedItems().map(itemJson),
  }, null, 2);
}

function download(text, type, ext) {
  const blob = new Blob([ext === 'csv' ? '\ufeff' + text : text], { type });
  const a = el('a', { href: URL.createObjectURL(blob), download: `ssl-check-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '')}.${ext}` });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast(t('act.copied')); } catch {
    const ta = el('textarea', { style: 'position:fixed;opacity:0' }); ta.value = text; document.body.append(ta); ta.select();
    try { document.execCommand('copy'); toast(t('act.copied')); } finally { ta.remove(); }
  }
}

els.exportMenu.addEventListener('click', (e) => {
  const act = e.target.closest('button[data-act]')?.dataset.act;
  if (!act) return;
  els.exportMenu.open = false;
  if (act === 'csv-dl') download(buildCsv(), 'text/csv;charset=utf-8', 'csv');
  else if (act === 'json-dl') download(buildJson(), 'application/json', 'json');
  else if (act === 'csv-copy') copyText(buildCsv());
  else if (act === 'json-copy') copyText(buildJson());
});

// ---------- language menu: close on outside click / Escape ----------
for (const menu of document.querySelectorAll('.langmenu, .xmenu')) {
  document.addEventListener('click', (e) => { if (menu.open && !menu.contains(e.target)) menu.open = false; });
  menu.addEventListener('keydown', (e) => { if (e.key === 'Escape' && menu.open) { menu.open = false; menu.querySelector('summary').focus(); } });
}

// ---------- boot ----------
(function boot() {
  if (els.mailOpt) {
    if (store.get(MAIL_KEY) === '0') els.mailOpt.checked = false;
    els.mailOpt.addEventListener('change', () => store.set(MAIL_KEY, els.mailOpt.checked ? '1' : '0'));
  }
  const sp = new URLSearchParams(location.search);
  // ?d= (share link), ?text= / ?url= (Web Share Target)
  const shared = [sp.get('d'), sp.get('text'), sp.get('url'), sp.get('title')].filter(Boolean).join('\n');
  if (shared) {
    els.q.value = sp.get('d') ? sp.get('d').split(',').join('\n') : shared;
    const p = updateDetect();
    if (p && p.hosts.length) run();
  } else {
    const saved = store.get(STORE_KEY);
    if (saved) { els.q.value = saved; updateDetect(); }
  }
  if ('serviceWorker' in navigator && location.protocol === 'https:') {
    addEventListener('load', () => navigator.serviceWorker.register(new URL('sw.js', import.meta.url)).catch(() => {}));
  }
})();
