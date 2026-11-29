// Mail configuration verdict from the /mail API result. Pure function (no DOM) so it can be unit-tested.

const RANK = { ok: 0, info: 0, warn: 1, error: 2 };
export const MAIL_CHIPS = ['mx', 'spf', 'dkim', 'dmarc'];

/**
 * @returns {{level:string, chips:Record<string,string>, checks:Array<{id:string, level:string, key:string, params?:object}>}}
 */
export function diagnoseMail(m) {
  const checks = [];
  const add = (id, level, key, params) => checks.push({ id, level, key, params });
  const mx = m.mx || {};
  const domain = m.domain;

  if (mx.nxdomain && !(mx.records || []).length) {
    add('mx', 'error', 'mail.nxdomain', { domain });
    return finish(true);
  }

  // ---- MX ----
  const recs = mx.records || [];
  if (mx.nullMx) add('mx', 'info', 'mx.null');
  else if (!recs.length) add('mx', 'warn', mx.implicit ? 'mx.implicit' : 'mx.none');
  else {
    const tested = recs.slice(0, 3);
    const names = (f) => tested.filter(f).map((r) => r.host).join(', ');
    const list = recs.map((r) => `${r.pref} ${r.host}`).join(', ');
    let bad = false;
    if (tested.some((r) => r.ipLiteral)) { add('mx', 'error', 'mx.ip', { hosts: names((r) => r.ipLiteral) }); bad = true; }
    if (tested.some((r) => !r.ipLiteral && r.resolvable === false)) {
      // Only an error when no MX at all is usable; otherwise mail is delivered to the next one.
      const allBad = tested.every((r) => r.ipLiteral || r.resolvable === false);
      add('mx', allBad ? 'error' : 'warn', 'mx.unresolvable', { hosts: names((r) => !r.ipLiteral && r.resolvable === false) });
      bad = true;
    }
    if (tested.some((r) => r.private)) { add('mx', 'error', 'mx.private', { hosts: names((r) => r.private) }); bad = true; }
    if (tested.some((r) => r.cname)) { add('mx', 'warn', 'mx.cname', { hosts: names((r) => r.cname) }); bad = true; }
    if (!bad) add('mx', 'ok', 'mx.ok', { list });
    if (mx.ptr) {
      if (!mx.ptr.ptr) add('ptr', 'warn', 'ptr.none', { ip: mx.ptr.ip });
      else if (mx.ptr.fcrdns === false) add('ptr', 'info', 'ptr.mismatch', { ip: mx.ptr.ip, ptr: mx.ptr.ptr });
      else add('ptr', 'ok', 'ptr.ok', { ip: mx.ptr.ip, ptr: mx.ptr.ptr });
    }
  }

  // ---- SPF ----
  const spf = m.spf || {};
  const spfRecs = spf.records || [];
  let spfOk = false;
  if (!spfRecs.length) add('spf', 'warn', 'spf.none');
  else if (spfRecs.length > 1) add('spf', 'error', 'spf.multiple', { n: spfRecs.length });
  else {
    const n = checks.length;
    if ((spf.syntax || []).length) add('spf', 'error', 'spf.syntax', { detail: spf.syntax.slice(0, 4).join(', ') });
    if (spf.lookups > 10) add('spf', 'error', 'spf.lookups', { n: spf.lookups });
    if ((spf.missing || []).length) add('spf', 'error', 'spf.includeMissing', { detail: spf.missing.join(', ') });
    if ((spf.voids || []).length > 2) add('spf', 'error', 'spf.void', { n: spf.voids.length, detail: spf.voids.join(', ') });
    else if ((spf.voids || []).length) add('spf', 'warn', 'spf.void', { n: spf.voids.length, detail: spf.voids.join(', ') });
    if (spf.all === '+all') add('spf', 'error', 'spf.passAll', { all: '+all' });
    else if (spf.all === '?all') add('spf', 'warn', 'spf.neutral');
    else if (!spf.all) add('spf', 'warn', 'spf.noAll');
    if (spf.ptr) add('spf', 'warn', 'spf.ptr');
    const errors = checks.slice(n).filter((c) => c.level === 'error').length;
    spfOk = errors === 0;
    if (spf.lookups >= 8 && spf.lookups <= 10) add('spf', 'warn', 'spf.lookupsNear', { n: spf.lookups });
    if (spfOk) add('spf', 'ok', 'spf.ok', { record: spf.record, n: spf.lookups });
    if (spf.incomplete) add('spf', 'info', 'spf.incomplete');
  }

  // ---- DKIM ----
  const dk = m.dkim || {};
  const sels = dk.selectors || [];
  let dkimOk = false;
  if (dk.wildcard) add('dkim', 'info', sels[0]?.revoked ? 'dkim.wildcardOff' : 'dkim.wildcard');
  else if (!sels.length) add('dkim', dk.incomplete ? 'info' : 'warn', dk.incomplete ? 'dkim.incomplete' : 'dkim.none', { n: dk.probed || 0 });
  else {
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
    if (good.length) { dkimOk = true; add('dkim', 'ok', 'dkim.ok', { selectors: good.join(', ') }); }
    else if (!checks.some((c) => c.id === 'dkim' && c.level === 'error')) add('dkim', 'warn', 'dkim.none', { n: dk.probed || 0 });
  }

  // ---- DMARC ----
  const dm = m.dmarc || {};
  const dmRecs = dm.records || [];
  let dmarcOk = false;
  if (!dmRecs.length) add('dmarc', 'warn', 'dmarc.none');
  else if (dmRecs.length > 1) add('dmarc', 'error', 'dmarc.multiple', { n: dmRecs.length });
  else if ((dm.errors || []).length) add('dmarc', 'error', 'dmarc.syntax', { detail: dm.errors.join(', ') });
  else {
    dmarcOk = true;
    add('dmarc', 'ok', 'dmarc.ok', { record: dm.record });
    if (dm.inherited) add('dmarc', 'info', 'dmarc.inherited', { domain: dm.source });
    if (dm.policy === 'none') add('dmarc', 'warn', 'dmarc.pnone');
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
    else if (st.policy && (st.uncovered || []).length) {
      add('mtasts', st.policy.mode === 'enforce' ? 'error' : 'warn', 'mtasts.mismatch', { patterns: st.policy.mx.join(', '), hosts: st.uncovered.join(', ') });
    } else if (st.policy) add('mtasts', 'ok', 'mtasts.ok', { mode: st.policy.mode });
  }
  if (m.tlsRpt) add('tlsrpt', 'ok', 'tlsrpt.ok', { record: m.tlsRpt });
  if (m.bimi) add('bimi', 'ok', 'bimi.ok', { record: m.bimi });

  // ---- Gmail / Yahoo bulk-sender baseline ----
  if (!mx.nullMx) {
    const missing = [!spfOk && 'SPF', !dkimOk && 'DKIM', !dmarcOk && 'DMARC'].filter(Boolean);
    if (missing.length) add('req', 'warn', 'mail.req.missing', { missing: missing.join(', ') });
    else add('req', 'ok', 'mail.req.ok');
  }
  add('smtp', 'info', 'mail.smtpNote');
  return finish(false);

  function finish(nx) {
    let level = 'ok';
    for (const c of checks) if (RANK[c.level] > RANK[level]) level = c.level;
    const chips = {};
    for (const id of MAIL_CHIPS) {
      const own = checks.filter((c) => c.id === id);
      if (nx) chips[id] = 'error';
      else if (!own.length) chips[id] = 'na';
      else if (own.every((c) => c.level === 'info')) chips[id] = 'info';
      else chips[id] = own.reduce((acc, c) => (c.level !== 'info' && RANK[c.level] > RANK[acc] ? c.level : acc), 'ok');
    }
    if (!nx && mx.nullMx) chips.mx = 'info';
    return { level, chips, checks };
  }
}
