// Mail configuration verdict from the /mail API result. Pure function (no DOM) so it can be unit-tested.
// Principle: "could not check" (DNS failure, budget, unknown DKIM selector) is never reported as "missing".

const RANK = { ok: 0, info: 0, warn: 1, error: 2 };
export const MAIL_CHIPS = ['mx', 'spf', 'dkim', 'dmarc'];

/**
 * @returns {{level:string, chips:Record<string,string>, checks:Array<{id:string, level:string, key:string, params?:object}>}}
 */
export function diagnoseMail(m) {
  const checks = [];
  const add = (id, level, key, params) => checks.push({ id, level, key, params });
  const mx = m.mx || {};
  const spf = m.spf || {};
  const dk = m.dkim || {};
  const dm = m.dmarc || {};
  const domain = m.domain;
  const recs = mx.records || [];

  if (mx.nxdomain && !recs.length) {
    add('mx', 'error', 'mail.nxdomain', { domain });
    return finish('nx');
  }

  // A domain with no MX, SPF, DMARC or DKIM at all simply does not use email.
  const nothing = !mx.dnsError && !recs.length && !mx.nullMx && !(spf.records || []).length && !spf.quoted && !spf.dnsError
    && !(dm.records || []).length && !dm.quoted && !dm.dnsError && !(dk.selectors || []).length;
  if (nothing) {
    add('mail', 'info', 'mail.unused', { domain });
    add('smtp', 'info', 'mail.smtpNote');
    return finish('unused');
  }

  // ---- MX ----
  if (mx.dnsError) add('mx', 'info', 'mail.dnsError', { what: 'MX' });
  else if (mx.nullMx) add('mx', 'info', 'mx.null');
  else if (!recs.length) add('mx', 'warn', mx.implicit ? 'mx.implicit' : 'mx.none');
  else {
    const tested = recs.slice(0, 3);
    const names = (f) => tested.filter(f).map((r) => r.host).join(', ');
    let bad = false;
    if (tested.some((r) => r.ipLiteral)) { add('mx', 'error', 'mx.ip', { hosts: names((r) => r.ipLiteral) }); bad = true; }
    const unres = tested.filter((r) => !r.ipLiteral && r.resolvable === false);
    if (unres.length) {
      // An error only when no tested MX is usable; otherwise mail goes to the next one.
      const allBad = tested.every((r) => r.ipLiteral || r.resolvable === false);
      add('mx', allBad ? 'error' : 'warn', 'mx.unresolvable', { hosts: unres.map((r) => r.host).join(', ') });
      bad = true;
    }
    if (tested.some((r) => r.private)) { add('mx', 'error', 'mx.private', { hosts: names((r) => r.private) }); bad = true; }
    if (tested.some((r) => r.cname)) { add('mx', 'warn', 'mx.cname', { hosts: names((r) => r.cname) }); bad = true; }
    if (tested.some((r) => r.dnsError)) add('mx', 'info', 'mail.dnsError', { what: names((r) => r.dnsError) });
    if (!bad) add('mx', 'ok', 'mx.ok', { list: recs.map((r) => `${r.pref} ${r.host}`).join(', ') });
    if (mx.ptr) {
      if (!mx.ptr.ptr) add('ptr', 'warn', 'ptr.none', { ip: mx.ptr.ip });
      else if (mx.ptr.fcrdns === false) add('ptr', 'info', 'ptr.mismatch', { ip: mx.ptr.ip, ptr: mx.ptr.ptr });
      else add('ptr', 'ok', 'ptr.ok', { ip: mx.ptr.ip, ptr: mx.ptr.ptr });
    }
  }

  // ---- SPF ----
  const spfRecs = spf.records || [];
  let spfState = 'missing'; // ok | missing | broken | unknown
  if (spf.dnsError && !spfRecs.length) { add('spf', 'info', 'mail.dnsError', { what: 'SPF' }); spfState = 'unknown'; }
  else if (!spfRecs.length) {
    if (spf.quoted) { add('spf', 'error', 'spf.quoted'); spfState = 'broken'; }
    else add('spf', 'warn', 'spf.none');
  } else if (spfRecs.length > 1) { add('spf', 'error', 'spf.multiple', { n: spfRecs.length }); spfState = 'broken'; }
  else {
    const start = checks.length;
    if ((spf.syntax || []).length) add('spf', 'error', 'spf.syntax', { detail: spf.syntax.slice(0, 4).join(', ') });
    if ((spf.loops || []).length) add('spf', 'error', 'spf.loop', { detail: [...new Set(spf.loops)].join(', ') });
    if (spf.lookups > 10) add('spf', 'error', 'spf.lookups', { n: spf.lookups });
    if ((spf.missing || []).length) add('spf', 'error', 'spf.includeMissing', { detail: [...new Set(spf.missing)].join(', ') });
    if ((spf.nestedPassAll || []).length) add('spf', 'error', 'spf.includePassAll', { detail: [...new Set(spf.nestedPassAll)].join(', ') });
    const via = spf.allVia ? ` (redirect=${spf.allVia})` : '';
    if (spf.all === '+all') add('spf', 'error', 'spf.passAll', { all: `+all${via}` });
    else if (spf.all === '?all' || (!spf.all && spf.hasRedirect && !spf.incomplete && !spf.dnsError)) add('spf', 'warn', 'spf.neutral', { via });
    else if (!spf.all && !spf.hasRedirect) add('spf', 'warn', 'spf.noAll');
    if (spf.ptr) add('spf', 'warn', 'spf.ptr');
    const broken = checks.slice(start).some((c) => c.level === 'error');
    if (spf.incomplete && !broken) add('spf', 'warn', 'spf.incomplete', { n: spf.lookups });
    if (spf.dnsError && !broken) add('spf', 'info', 'mail.dnsError', { what: 'SPF include' });
    if (spf.macros) add('spf', 'info', 'spf.macro');
    if (spf.lookups >= 8 && spf.lookups <= 10 && !spf.incomplete) add('spf', 'warn', 'spf.lookupsNear', { n: spf.lookups });
    spfState = broken ? 'broken' : (spf.incomplete || spf.dnsError ? 'unknown' : 'ok');
    if (spfState === 'ok') add('spf', 'ok', 'spf.ok', { record: spf.record, n: spf.lookups });
    else if (spfState === 'unknown') checks.push({ id: 'spf', level: 'info', key: 'spf.record', params: { record: spf.record } });
  }
  const nonSending = !!spf.nonSending || !!mx.nullMx;

  // ---- DKIM ----
  const sels = dk.selectors || [];
  let dkimState = 'unknown'; // ok | unknown | broken | off
  if (dk.wildcard) {
    dkimState = sels[0]?.revoked ? 'off' : 'ok';
    add('dkim', 'info', sels[0]?.revoked ? 'dkim.wildcardOff' : 'dkim.wildcard');
  } else if (!sels.length) {
    if (nonSending) dkimState = 'off';
    else add('dkim', 'info', dk.incomplete ? 'dkim.incomplete' : 'dkim.none', { n: dk.probed || 0 });
  } else {
    const good = [];
    for (const s of sels) {
      if (s.revoked) add('dkim', 'info', 'dkim.revoked', { selector: s.selector });
      else if (s.error) add('dkim', 'error', 'dkim.invalid', { selector: s.selector, detail: s.error });
      else if (s.keyType === 'rsa' && s.bits && s.bits < 1024) add('dkim', 'error', 'dkim.weak', { selector: s.selector, bits: s.bits });
      else {
        if (s.keyType === 'rsa' && s.bits && s.bits < 2048) add('dkim', 'warn', 'dkim.k1024', { selector: s.selector, bits: s.bits });
        if (s.testing) add('dkim', 'info', 'dkim.testing', { selector: s.selector });
        good.push(`${s.selector} (${s.keyType.toUpperCase()}${s.bits ? ` ${s.bits}bit` : ''})`);
      }
    }
    if (good.length) { dkimState = 'ok'; add('dkim', 'ok', 'dkim.ok', { selectors: good.join(', ') }); }
    else if (checks.some((c) => c.id === 'dkim' && c.level === 'error')) dkimState = 'broken';
    else add('dkim', 'info', 'dkim.none', { n: dk.probed || 0 });
  }

  // ---- DMARC ----
  const dmRecs = dm.records || [];
  let dmarcState = 'missing';
  if (dm.dnsError) { add('dmarc', 'info', 'mail.dnsError', { what: 'DMARC' }); dmarcState = 'unknown'; }
  else if (!dmRecs.length) {
    if (dm.quoted) { add('dmarc', 'error', 'dmarc.quoted'); dmarcState = 'broken'; }
    else add('dmarc', 'warn', 'dmarc.none');
  } else if (dmRecs.length > 1) { add('dmarc', 'error', 'dmarc.multiple', { n: dmRecs.length }); dmarcState = 'broken'; }
  else if ((dm.errors || []).length) { add('dmarc', 'error', 'dmarc.syntax', { detail: dm.errors.join(', ') }); dmarcState = 'broken'; }
  else {
    dmarcState = 'ok';
    add('dmarc', 'ok', 'dmarc.ok', { record: dm.record });
    if ((dm.warnings || []).length) add('dmarc', 'warn', 'dmarc.tagErrors', { detail: dm.warnings.join(', ') });
    if (dm.inherited) add('dmarc', 'info', 'dmarc.inherited', { domain: dm.source, policy: dm.effectivePolicy || '-' });
    if ((dm.effectivePolicy || dm.policy) === 'none') add('dmarc', 'warn', 'dmarc.pnone');
    if (dm.pct < 100) add('dmarc', 'info', 'dmarc.pct', { pct: dm.pct });
    if (!(dm.rua || []).length) add('dmarc', 'info', 'dmarc.norua');
    for (const a of dm.ruaAuth || []) {
      if (!a.authorized) add('dmarc', 'warn', 'dmarc.ruaAuth', { domain: a.domain, record: `${dm.source}._report._dmarc.${a.domain}` });
    }
  }

  // ---- MTA-STS / TLS-RPT / BIMI ----
  const st = m.mtaSts || {};
  if (st.txt) {
    if (st.fetchError) add('mtasts', 'warn', 'mtasts.fetch', { domain });
    else if (st.policy && st.policy.errors.length) add('mtasts', 'warn', 'mtasts.invalid', { detail: st.policy.errors.join(', ') });
    else if (st.policy && st.policy.mode !== 'none' && (st.uncovered || []).length) {
      add('mtasts', st.policy.mode === 'enforce' ? 'error' : 'warn', 'mtasts.mismatch', { patterns: st.policy.mx.join(', '), hosts: st.uncovered.join(', ') });
    } else if (st.policy) add('mtasts', 'ok', 'mtasts.ok', { mode: st.policy.mode });
    if (st.policy && st.contentTypeOk === false) add('mtasts', 'warn', 'mtasts.ctype');
  }
  if (m.tlsRpt) add('tlsrpt', 'ok', 'tlsrpt.ok', { record: m.tlsRpt });
  if (m.bimi) add('bimi', 'ok', 'bimi.ok', { record: m.bimi });

  // ---- Gmail / Yahoo bulk-sender baseline (only for domains that send mail) ----
  if (!nonSending) {
    const missing = [spfState === 'missing' || spfState === 'broken' ? 'SPF' : null, dmarcState === 'missing' || dmarcState === 'broken' ? 'DMARC' : null].filter(Boolean);
    if (missing.length) add('req', 'warn', 'mail.req.missing', { missing: missing.join(', ') });
    else if (spfState === 'ok' && dmarcState === 'ok' && dkimState === 'ok') add('req', 'ok', 'mail.req.ok');
    else if (spfState === 'ok' && dmarcState === 'ok' && dkimState === 'unknown') add('req', 'info', 'mail.req.dkimUnknown');
  } else if (spf.nonSending) add('req', 'info', 'mail.nonSending');
  add('smtp', 'info', 'mail.smtpNote');
  return finish(null);

  function finish(mode) {
    let level = 'ok';
    for (const c of checks) if (RANK[c.level] > RANK[level]) level = c.level;
    const chips = {};
    for (const id of MAIL_CHIPS) {
      const own = checks.filter((c) => c.id === id);
      if (mode === 'nx') chips[id] = 'error';
      else if (mode === 'unused') chips[id] = 'na';
      else if (!own.length) chips[id] = id === 'dkim' && dkimState === 'off' ? 'info' : 'na';
      else if (own.every((c) => c.level === 'info')) chips[id] = 'info';
      else chips[id] = own.reduce((acc, c) => (c.level !== 'info' && RANK[c.level] > RANK[acc] ? c.level : acc), 'ok');
    }
    if (!mode && mx.nullMx) chips.mx = 'info';
    return { level, chips, checks };
  }
}
