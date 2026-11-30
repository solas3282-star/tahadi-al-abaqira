/* ============================================================
   تحدي العباقرة — API  (Cloudflare Worker + D1)
   Stage 1: question bank overlay + optional student accounts + progress sync
   ============================================================ */

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'authorization,content-type,x-bootstrap',
  'access-control-allow-methods': 'GET,POST,OPTIONS',
  'access-control-max-age': '86400'
};
function j(obj, status, extra) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: Object.assign({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }, CORS, extra || {})
  });
}
const now = () => Date.now();

/* ---------- crypto helpers ---------- */
function bufToHex(u8) { let s = ''; for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, '0'); return s; }
function hexToBuf(h) { const u = new Uint8Array(h.length / 2); for (let i = 0; i < u.length; i++) u[i] = parseInt(h.substr(i * 2, 2), 16); return u; }
function b64url(u8) {
  let s = ''; for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function randTok(n) { const u = new Uint8Array(n || 32); crypto.getRandomValues(u); return b64url(u); }
async function sha256hex(str) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return bufToHex(new Uint8Array(b));
}
async function pbkdf2(pw, saltHex, iters) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: hexToBuf(saltHex), iterations: iters, hash: 'SHA-256' }, key, 256);
  return bufToHex(new Uint8Array(bits));
}
async function hashPw(pw) {
  const salt = bufToHex(crypto.getRandomValues(new Uint8Array(16)));
  const iters = 100000;
  return 'pbkdf2$' + iters + '$' + salt + '$' + (await pbkdf2(pw, salt, iters));
}
async function checkPw(pw, stored) {
  if (!stored) return false;
  const parts = String(stored).split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
  const got = await pbkdf2(pw, parts[2], parseInt(parts[1], 10));
  // constant-time-ish compare
  if (got.length !== parts[3].length) return false;
  let d = 0; for (let i = 0; i < got.length; i++) d |= got.charCodeAt(i) ^ parts[3].charCodeAt(i);
  return d === 0;
}

/* ---------- small utilities ---------- */
async function body(req) { try { return await req.json(); } catch (e) { return {}; } }
function s(v, max) { return String(v == null ? '' : v).trim().slice(0, max || 200); }
function normPhone(v) {
  let d = String(v == null ? '' : v).replace(/[^\d]/g, '');
  if (d.startsWith('00')) d = d.slice(2);
  if (d.startsWith('20')) d = '0' + d.slice(2);
  if (d.length === 10 && d.startsWith('1')) d = '0' + d;
  return d;
}
function okPhone(d) { return /^01[0-9]{9}$/.test(d); }
function ip(req) { return req.headers.get('cf-connecting-ip') || req.headers.get('x-forwarded-for') || 'unknown'; }

async function rate(env, req, bucket, limit, windowSec) {
  const w = windowSec || 60;
  const slot = Math.floor(now() / (w * 1000));
  const k = bucket + '|' + ip(req) + '|' + slot;
  const exp = (slot + 1) * w * 1000;
  try {
    await env.DB.prepare('INSERT INTO rl(k,n,exp) VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=n+1').bind(k, exp).run();
    const row = await env.DB.prepare('SELECT n FROM rl WHERE k=?').bind(k).first();
    if (row && row.n > limit) return false;
    if (Math.random() < 0.05) await env.DB.prepare('DELETE FROM rl WHERE exp < ?').bind(now() - 3600000).run();
    return true;
  } catch (e) { return true; }
}

/* ---------- auth ---------- */
async function mint(env, role, ref, days) {
  const tok = randTok(32);
  const h = await sha256hex(tok);
  await env.DB.prepare('INSERT INTO sessions(tok,role,ref,exp,created_at) VALUES(?,?,?,?,?)')
    .bind(h, role, ref || null, now() + (days || 30) * 86400000, now()).run();
  return tok;
}
async function auth(req, env, role) {
  const h = req.headers.get('authorization') || '';
  const m = h.match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  const th = await sha256hex(m[1].trim());
  const row = await env.DB.prepare('SELECT tok,role,ref,exp FROM sessions WHERE tok=?').bind(th).first();
  if (!row || row.exp < now()) return null;
  if (role && row.role !== role) return null;
  return row;
}

/* ---------- public: question bank overlay ---------- */
async function bank(req, env, url) {
  const ent = await lessonsEntitled(req, env);
  const grade = s(url.searchParams.get('grade') || 'g2', 4);
  const rows = await env.DB.prepare(
    'SELECT id,base_id,kind,world,lv,q,opts,ans,expl,cit,deleted,updated_at FROM qbank WHERE grade=? AND deleted=0 ORDER BY updated_at ASC'
  ).bind(grade).all();
  const dels = await env.DB.prepare('SELECT base_id,updated_at FROM qbank WHERE grade=? AND deleted=1 AND base_id IS NOT NULL').bind(grade).all();
  const items = (rows.results || []).filter(r => ent || Number(r.world) < 2).map(r => ({
    id: r.id, baseId: r.base_id, kind: r.kind, w: r.world, lv: r.lv,
    q: r.q, opts: JSON.parse(r.opts || '[]'), ans: r.ans, expl: r.expl, cit: r.cit, upd: r.updated_at
  }));
  const rev = items.length + ':' + (items.length ? items[items.length - 1].upd : 0) + ':' + (dels.results || []).length;
  return j({ ok: true, grade, rev, items, dels: (dels.results || []).map(r => r.base_id) },
    200, { 'cache-control': 'no-store' });
}

/* ---------- students ---------- */
async function findStudent(env, phone, name) {
  return await env.DB.prepare('SELECT id,name,phone,grade,prog FROM students WHERE phone=? AND lower(trim(name))=lower(?) AND deleted=0')
    .bind(phone, name).first();
}
async function reg(req, env, isLogin) {
  if (!(await rate(env, req, 'reg', isLogin ? 20 : 12))) return j({ ok: false, error: 'rate' }, 429);
  const b = await body(req);
  const name = s(b.name, 40), phone = normPhone(b.phone), grade = s(b.grade || 'g2', 4);
  if (name.length < 2) return j({ ok: false, error: 'name' }, 400);
  if (!okPhone(phone)) return j({ ok: false, error: 'phone' }, 400);
  let st = await findStudent(env, phone, name);
  if (!st) {
    if (isLogin) return j({ ok: false, error: 'not_found' }, 404);
    if (b.consent !== true && b.consent !== 1 && b.consent !== '1') return j({ ok: false, error: 'consent' }, 400);
    const id = 'st_' + crypto.randomUUID().replace(/-/g, '').slice(0, 20);
    await env.DB.prepare('INSERT INTO students(id,name,phone,grade,consent,device,created_at,last_seen,prog,deleted) VALUES(?,?,?,?,?,?,?,?,?,0)')
      .bind(id, name, phone, grade, 1, s(b.device, 40), now(), now(), '{}').run();
    st = await findStudent(env, phone, name);
  } else {
    await env.DB.prepare('UPDATE students SET last_seen=?, grade=? WHERE id=?').bind(now(), grade, st.id).run();
  }
  // a student who played before registering sends the progress already on the phone:
  // merge it into the account instead of throwing it away
  let progNow = JSON.parse(st.prog || '{}');
  if (b.prog && typeof b.prog === 'object') {
    progNow = mergeProg(progNow, b.prog);
    await env.DB.prepare('UPDATE students SET prog=? WHERE id=?').bind(JSON.stringify(progNow).slice(0, 20000), st.id).run();
  }
  const tok = await mint(env, 'student', st.id, 180);
  return j({ ok: true, token: tok, sid: st.id, name: st.name, prog: progNow });
}
function mergeProg(a, b) {
  a = a || {}; b = b || {};
  const out = { v: 1, grades: {} };
  const keys = new Set(Object.keys(a.grades || {}).concat(Object.keys(b.grades || {})));
  keys.forEach(g => {
    const x = (a.grades || {})[g] || {}, y = (b.grades || {})[g] || {};
    const o = {
      w: Object.assign({}, x.w || {}),
      lit: Object.assign({}, x.lit || {}, y.lit || {}),
      done: (x.done || y.done) ? 1 : 0,
      badge: (x.badge || y.badge) ? 1 : 0,
      doneAt: x.doneAt || y.doneAt || 0,
      best: Object.assign({}, x.best || {})
    };
    for (const k in (y.w || {})) o.w[k] = Math.max(Number(o.w[k] || 0), Number(y.w[k] || 0));
    for (const k in (y.best || {})) o.best[k] = Math.max(Number(o.best[k] || 0), Number(y.best[k] || 0));
    out.grades[g] = o;
  });
  out.upd = now();
  return out;
}
async function me(req, env) {
  const a = await auth(req, env, 'student');
  if (!a) return j({ ok: false, error: 'auth' }, 401);
  const st = await env.DB.prepare('SELECT id,name,grade,prog FROM students WHERE id=? AND deleted=0').bind(a.ref).first();
  if (!st) return j({ ok: false, error: 'gone' }, 404);
  return j({ ok: true, name: st.name, grade: st.grade, prog: JSON.parse(st.prog || '{}') });
}
async function prog(req, env) {
  const a = await auth(req, env, 'student');
  if (!a) return j({ ok: false, error: 'auth' }, 401);
  if (!(await rate(env, req, 'prog', 120))) return j({ ok: false, error: 'rate' }, 429);
  const b = await body(req);
  const st = await env.DB.prepare('SELECT prog FROM students WHERE id=? AND deleted=0').bind(a.ref).first();
  if (!st) return j({ ok: false, error: 'gone' }, 404);
  const merged = mergeProg(JSON.parse(st.prog || '{}'), b.prog || {});
  const txt = JSON.stringify(merged).slice(0, 20000);
  await env.DB.prepare('UPDATE students SET prog=?, last_seen=? WHERE id=?').bind(txt, now(), a.ref).run();
  return j({ ok: true, prog: merged });
}

/* ---------- admin ---------- */
async function meta(env, k) {
  const r = await env.DB.prepare('SELECT v FROM meta WHERE k=?').bind(k).first();
  return r ? r.v : null;
}
async function setMeta(env, k, v) {
  await env.DB.prepare('INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(k, v).run();
}
async function adminInit(req, env) {
  if (await meta(env, 'pw_hash')) return j({ ok: false, error: 'already_init' }, 409);
  const boot = req.headers.get('x-bootstrap') || '';
  if (!env.BOOTSTRAP || boot !== env.BOOTSTRAP) return j({ ok: false, error: 'bootstrap' }, 403);
  const b = await body(req);
  const pw = String(b.password || '');
  if (pw.length < 10) return j({ ok: false, error: 'weak' }, 400);
  await setMeta(env, 'pw_hash', await hashPw(pw));
  return j({ ok: true });
}
async function adminLogin(req, env) {
  if (!(await rate(env, req, 'adminlogin', 8))) return j({ ok: false, error: 'rate' }, 429);
  const b = await body(req);
  const stored = await meta(env, 'pw_hash');
  if (!stored) return j({ ok: false, error: 'not_init' }, 409);
  if (!(await checkPw(String(b.password || ''), stored))) return j({ ok: false, error: 'bad' }, 401);
  const tok = await mint(env, 'admin', 'admin', 30);
  return j({ ok: true, token: tok });
}
async function adminPw(req, env) {
  const b = await body(req);
  const pw = String(b.password || '');
  if (pw.length < 10) return j({ ok: false, error: 'weak' }, 400);
  await setMeta(env, 'pw_hash', await hashPw(pw));
  await env.DB.prepare("DELETE FROM sessions WHERE role='admin'").run();
  return j({ ok: true });
}
async function adminState(req, env) {
  const q = await env.DB.prepare('SELECT id,base_id,grade,kind,world,lv,q,opts,ans,expl,cit,deleted,created_at,updated_at FROM qbank ORDER BY updated_at DESC LIMIT 5000').all();
  const st = await env.DB.prepare('SELECT id,name,phone,grade,created_at,last_seen,prog,sub_plan,sub_until FROM students WHERE deleted=0 ORDER BY created_at DESC LIMIT 5000').all();
  const counts = {};
  for (const r of (q.results || [])) { const k = r.grade + ':' + (r.deleted ? 'del' : r.kind); counts[k] = (counts[k] || 0) + 1; }
  return j({ ok: true, questions: (q.results || []).map(r => Object.assign({}, r, { opts: JSON.parse(r.opts || '[]') })), students: st.results || [], counts });
}
async function adminQ(req, env) {
  const b = await body(req);
  const kind = s(b.kind, 6);
  if (!['mcq', 'tf', 'essay'].includes(kind)) return j({ ok: false, error: 'kind' }, 400);
  const grade = s(b.grade || 'g2', 4);
  const world = parseInt(b.w, 10);
  if (!(world >= 0 && world <= 40)) return j({ ok: false, error: 'world' }, 400);
  const q = s(b.q, 1200);
  if (q.length < 3) return j({ ok: false, error: 'q' }, 400);
  const opts = kind === 'essay' ? [] : (Array.isArray(b.opts) ? b.opts : []).map(o => s(o, 300)).filter(o => o.length > 0).slice(0, 6);
  const ans = s(b.ans, 400), expl = s(b.expl, 1500), cit = s(b.cit, 400);
  const lv = Math.min(3, Math.max(1, parseInt(b.lv, 10) || 2));
  const baseId = b.baseId ? s(b.baseId, 60) : null;
  const t = now();
  if (b.id) {
    const id = s(b.id, 60);
    const row = await env.DB.prepare('SELECT id FROM qbank WHERE id=?').bind(id).first();
    if (!row) return j({ ok: false, error: 'missing' }, 404);
    await env.DB.prepare('UPDATE qbank SET grade=?,kind=?,world=?,lv=?,q=?,opts=?,ans=?,expl=?,cit=?,deleted=0,updated_at=? WHERE id=?')
      .bind(grade, kind, world, lv, q, JSON.stringify(opts), ans, expl, cit, t, id).run();
    return j({ ok: true, id });
  }
  if (baseId) {
    const row = await env.DB.prepare('SELECT id FROM qbank WHERE base_id=? AND grade=?').bind(baseId, grade).first();
    if (row) {
      await env.DB.prepare('UPDATE qbank SET kind=?,world=?,lv=?,q=?,opts=?,ans=?,expl=?,cit=?,deleted=0,updated_at=? WHERE id=?')
        .bind(kind, world, lv, q, JSON.stringify(opts), ans, expl, cit, t, row.id).run();
      return j({ ok: true, id: row.id });
    }
  }
  const id = 'q_' + crypto.randomUUID().replace(/-/g, '').slice(0, 20);
  await env.DB.prepare('INSERT INTO qbank(id,base_id,grade,kind,world,lv,q,opts,ans,expl,cit,deleted,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,0,?,?)')
    .bind(id, baseId, grade, kind, world, lv, q, JSON.stringify(opts), ans, expl, cit, t, t).run();
  return j({ ok: true, id });
}
async function adminDel(req, env) {
  const b = await body(req);
  const id = s(b.id, 60);
  const row = await env.DB.prepare('SELECT id,base_id FROM qbank WHERE id=?').bind(id).first();
  if (!row) return j({ ok: false, error: 'missing' }, 404);
  if (b.hard === true || b.hard === 1) {
    await env.DB.prepare('DELETE FROM qbank WHERE id=?').bind(id).run();
    return j({ ok: true, hard: true });
  }
  if (row.base_id) {
    await env.DB.prepare('UPDATE qbank SET deleted=1,updated_at=? WHERE id=?').bind(now(), id).run();
  } else {
    await env.DB.prepare('DELETE FROM qbank WHERE id=?').bind(id).run();
  }
  return j({ ok: true });
}
async function adminDelBase(req, env) {
  // hide an embedded question (one that lives inside the game file)
  const b = await body(req);
  const baseId = s(b.baseId, 60), grade = s(b.grade || 'g2', 4);
  if (!baseId) return j({ ok: false, error: 'baseId' }, 400);
  const t = now();
  const row = await env.DB.prepare('SELECT id FROM qbank WHERE base_id=? AND grade=?').bind(baseId, grade).first();
  if (row) {
    await env.DB.prepare('UPDATE qbank SET deleted=1,updated_at=? WHERE id=?').bind(t, row.id).run();
  } else {
    const id = 'q_' + crypto.randomUUID().replace(/-/g, '').slice(0, 20);
    await env.DB.prepare('INSERT INTO qbank(id,base_id,grade,kind,world,lv,q,opts,ans,expl,cit,deleted,created_at,updated_at) VALUES(?,?,?,?,0,2,?,?,?,?,?,1,?,?)')
      .bind(id, baseId, grade, 'mcq', '', '[]', '', '', '', t, t).run();
  }
  return j({ ok: true });
}
async function adminStudentDel(req, env) {
  const b = await body(req);
  const id = s(b.id, 60);
  if (!id) return j({ ok: false, error: 'id' }, 400);
  await env.DB.prepare('DELETE FROM students WHERE id=?').bind(id).run();
  await env.DB.prepare("DELETE FROM sessions WHERE role='student' AND ref=?").bind(id).run();
  return j({ ok: true });
}
async function adminExport(req, env) {
  const q = await env.DB.prepare('SELECT * FROM qbank ORDER BY grade,world,created_at').all();
  const st = await env.DB.prepare('SELECT id,name,phone,grade,consent,created_at,last_seen,prog FROM students WHERE deleted=0').all();
  return j({ ok: true, at: now(), questions: q.results || [], students: st.results || [] });
}

/* ---------------- المرحلة الثانية: العضوية الذهبية + نافس صديقك ---------------- */
const SUB_DEFAULTS = {
  wallet: '', wa: '', walletShow: false,
  plans: {
    m: { t: 'الاشتراك الشهري', price: 39, days: 30 },
    y: { t: 'اشتراك ٣ شهور', price: 99, days: 90 }
  }
};
async function subCfg(env) {
  const v = await meta(env, 'subcfg');
  if (!v) return SUB_DEFAULTS;
  try {
    const c = JSON.parse(v);
    return {
      wallet: c.wallet || '', wa: c.wa || '', walletShow: !!c.walletShow,
      plans: {
        m: Object.assign({}, SUB_DEFAULTS.plans.m, (c.plans && c.plans.m) || {}),
        y: Object.assign({}, SUB_DEFAULTS.plans.y, (c.plans && c.plans.y) || {})
      }
    };
  } catch (e) { return SUB_DEFAULTS; }
}
async function subInfo(env) {
  const c = await subCfg(env);
  return j({ ok: true, wallet: (c.walletShow ? c.wallet : ''), wa: c.wa, plans: c.plans, free: { g1: [0, 1], g2: [0, 1] } });
}
function subOf(st) {
  const until = Number(st.sub_until || 0);
  return { active: until > now(), plan: st.sub_plan || '', until, grade: st.sub_grade || '' };
}
async function subStatus(req, env) {
  const a = await auth(req, env, 'student');
  if (!a) return j({ ok: false, error: 'auth' }, 401);
  const st = await env.DB.prepare('SELECT sub_plan,sub_until,sub_grade FROM students WHERE id=? AND deleted=0').bind(a.ref).first();
  if (!st) return j({ ok: false, error: 'gone' }, 404);
  return j(Object.assign({ ok: true }, subOf(st)));
}
function genCode(plan) {
  const abc = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  const u = new Uint8Array(10); crypto.getRandomValues(u);
  let s = ''; for (let i = 0; i < 10; i++) s += abc[u[i] % abc.length];
  return (plan === 'm' ? 'M' : plan === 'y' ? 'Y' : 'G') + '-' + s.slice(0, 5) + '-' + s.slice(5);
}
async function subActivate(req, env) {
  const a = await auth(req, env, 'student');
  if (!a) return j({ ok: false, error: 'auth' }, 401);
  if (!(await rate(env, req, 'subact', 10))) return j({ ok: false, error: 'rate' }, 429);
  const b = await body(req);
  const code = s(b.code, 20).toUpperCase().replace(/\s+/g, '');
  if (code.length < 6) return j({ ok: false, error: 'code' }, 400);
  const row = await env.DB.prepare('SELECT * FROM codes WHERE code=?').bind(code).first();
  if (!row || row.revoked) return j({ ok: false, error: 'bad_code' }, 404);
  const st = await env.DB.prepare('SELECT id,grade,sub_until FROM students WHERE id=? AND deleted=0').bind(a.ref).first();
  if (!st) return j({ ok: false, error: 'gone' }, 404);
  if (row.used_by && row.used_by !== st.id) return j({ ok: false, error: 'used' }, 409);
  if (row.grade !== 'any' && row.grade !== st.grade) return j({ ok: false, error: 'grade' }, 400);
  const until = Math.max(now(), Number(st.sub_until || 0)) + Number(row.days) * 86400000;
  await env.DB.prepare('UPDATE students SET sub_plan=?, sub_until=?, sub_grade=? WHERE id=?').bind(row.plan, until, st.grade, st.id).run();
  if (!row.used_by) await env.DB.prepare('UPDATE codes SET used_by=?, used_at=? WHERE id=?').bind(st.id, now(), row.id).run();
  return j({ ok: true, active: true, plan: row.plan, until, grade: st.grade });
}
async function adminSubs(req, env) {
  const cfg = await subCfg(env);
  const codes = await env.DB.prepare('SELECT c.id,c.code,c.plan,c.days,c.grade,c.note,c.created_at,c.used_at,c.revoked,st.name AS used_name,st.phone AS used_phone FROM codes c LEFT JOIN students st ON st.id=c.used_by ORDER BY c.created_at DESC LIMIT 500').all();
  const subs = await env.DB.prepare('SELECT id,name,phone,scode,grade,sub_plan,sub_until FROM students WHERE deleted=0 AND sub_until>0 ORDER BY sub_until DESC LIMIT 1000').all();
  const t = now();
  const counts = { m: 0, y: 0, gift: 0, active: 0, expired: 0 };
  for (const r of (subs.results || [])) {
    if (counts[r.sub_plan] != null) counts[r.sub_plan]++;
    if (Number(r.sub_until) > t) counts.active++; else counts.expired++;
  }
  return j({ ok: true, codes: codes.results || [], students: subs.results || [], counts, settings: cfg });
}
async function adminCode(req, env) {
  const b = await body(req);
  const plan = s(b.plan, 6);
  if (!['m', 'y', 'gift'].includes(plan)) return j({ ok: false, error: 'plan' }, 400);
  const cfg = await subCfg(env);
  let days = parseInt(b.days, 10);
  if (!(days > 0 && days <= 3660)) days = plan === 'gift' ? 30 : (cfg.plans[plan] ? cfg.plans[plan].days : 30);
  const grade = ['g1', 'g2', 'any'].includes(b.grade) ? b.grade : 'any';
  const note = s(b.note, 120);
  let code = genCode(plan), tries = 0;
  while ((await env.DB.prepare('SELECT id FROM codes WHERE code=?').bind(code).first()) && ++tries < 5) code = genCode(plan);
  const id = 'k_' + crypto.randomUUID().replace(/-/g, '').slice(0, 20);
  await env.DB.prepare('INSERT INTO codes(id,code,plan,days,grade,note,created_at,revoked) VALUES(?,?,?,?,?,?,?,0)')
    .bind(id, code, plan, days, grade, note, now()).run();
  return j({ ok: true, id, code, days });
}
async function adminCodeRevoke(req, env) {
  const b = await body(req);
  await env.DB.prepare('UPDATE codes SET revoked=1 WHERE id=?').bind(s(b.id, 40)).run();
  return j({ ok: true });
}
async function adminSubGrant(req, env) {
  const b = await body(req);
  const sid = s(b.sid, 40);
  const st = await env.DB.prepare('SELECT id,grade,sub_until FROM students WHERE id=? AND deleted=0').bind(sid).first();
  if (!st) return j({ ok: false, error: 'missing' }, 404);
  const plan = ['m', 'y', 'gift'].includes(b.plan) ? b.plan : 'gift';
  const cfg = await subCfg(env);
  let days = parseInt(b.days, 10);
  if (!(days > 0 && days <= 3660)) days = plan === 'gift' ? 30 : (cfg.plans[plan] ? cfg.plans[plan].days : 30);
  const until = Math.max(now(), Number(st.sub_until || 0)) + days * 86400000;
  await env.DB.prepare('UPDATE students SET sub_plan=?, sub_until=?, sub_grade=? WHERE id=?').bind(plan, until, st.grade, sid).run();
  return j({ ok: true, until });
}
async function adminSubRevoke(req, env) {
  const b = await body(req);
  await env.DB.prepare('UPDATE students SET sub_until=0 WHERE id=?').bind(s(b.sid, 40)).run();
  return j({ ok: true });
}
async function adminSettings(req, env) {
  const b = await body(req);
  const cfg = await subCfg(env);
  const wallet = s(b.wallet, 20).replace(/[^0-9+]/g, '');
  const wa = s(b.wa, 20).replace(/[^0-9]/g, '');
  const walletShow = b.walletShow === undefined ? !!cfg.walletShow : !!b.walletShow;
  const plans = cfg.plans;
  for (const k of ['m', 'y']) {
    if (b.plans && b.plans[k]) {
      const p = b.plans[k];
      const price = parseInt(p.price, 10), days = parseInt(p.days, 10);
      if (price > 0 && price <= 100000) plans[k].price = price;
      if (days > 0 && days <= 3660) plans[k].days = days;
      if (p.t) plans[k].t = s(p.t, 40);
    }
  }
  await setMeta(env, 'subcfg', JSON.stringify({ wallet, wa, walletShow, plans }));
  return j({ ok: true, settings: { wallet, wa, walletShow, plans } });
}
/* ---------------- نافس صديقك ---------------- */
async function chCreate(req, env) {
  if (!(await rate(env, req, 'chc', 20))) return j({ ok: false, error: 'rate' }, 429);
  const b = await body(req);
  const name = s(b.name, 40);
  if (name.length < 2) return j({ ok: false, error: 'name' }, 400);
  const grade = s(b.grade || 'g2', 4);
  const qs = Array.isArray(b.qs) ? b.qs.map(x => s(x, 40)).filter(x => /^b[0-9a-z]+$/.test(x)).slice(0, 30) : [];
  if (qs.length < 3) return j({ ok: false, error: 'qs' }, 400);
  const score = Math.max(0, Math.min(qs.length, parseInt(b.score, 10) || 0));
  const id = 'c_' + crypto.randomUUID().replace(/-/g, '').slice(0, 16);
  await env.DB.prepare('INSERT INTO challenges(id,name,grade,qs,score,total,plays,created_at,exp) VALUES(?,?,?,?,?,?,?,?,?)')
    .bind(id, name, grade, JSON.stringify(qs), score, qs.length, '[]', now(), now() + 30 * 86400000).run();
  return j({ ok: true, id });
}
async function chGet(env, url) {
  const id = s(url.searchParams.get('id'), 30);
  const row = await env.DB.prepare('SELECT * FROM challenges WHERE id=?').bind(id).first();
  if (!row) return j({ ok: false, error: 'missing' }, 404);
  if (row.exp < now()) { await env.DB.prepare('DELETE FROM challenges WHERE id=?').bind(id).run(); return j({ ok: false, error: 'expired' }, 410); }
  return j({ ok: true, id: row.id, name: row.name, grade: row.grade, qs: JSON.parse(row.qs), score: row.score, total: row.total, plays: JSON.parse(row.plays || '[]').slice(-20), created_at: row.created_at });
}
async function chPlay(req, env) {
  if (!(await rate(env, req, 'chp', 30))) return j({ ok: false, error: 'rate' }, 429);
  const b = await body(req);
  const id = s(b.id, 30);
  const row = await env.DB.prepare('SELECT * FROM challenges WHERE id=?').bind(id).first();
  if (!row || row.exp < now()) return j({ ok: false, error: 'missing' }, 404);
  const name = s(b.name, 40);
  if (name.length < 2) return j({ ok: false, error: 'name' }, 400);
  const score = Math.max(0, Math.min(Number(row.total), parseInt(b.score, 10) || 0));
  let plays = JSON.parse(row.plays || '[]');
  plays.push({ name, score, at: now() });
  if (plays.length > 50) plays = plays.slice(-50);
  await env.DB.prepare('UPDATE challenges SET plays=? WHERE id=?').bind(JSON.stringify(plays), id).run();
  return j({ ok: true, plays: plays.slice(-20) });
}

/* ---------- router ---------- */
/* ---------------- المرحلة الثالثة: طلب اشتراك + كود تفعيل مرتبط بالطالب ---------------- */
const ABC = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
function randChars(n) { const u = new Uint8Array(n); crypto.getRandomValues(u); let o = ''; for (let i = 0; i < n; i++) o += ABC[u[i] % ABC.length]; return o; }
function genScode() { const r = randChars(8); return 'S-' + r.slice(0, 4) + '-' + r.slice(4); }
async function uniqScode(env) {
  for (let i = 0; i < 8; i++) {
    const c = genScode();
    if (!(await env.DB.prepare('SELECT id FROM students WHERE scode=?').bind(c).first())) return c;
  }
  return genScode() + randChars(2);
}
async function studentOf(req, env) {
  const a = await auth(req, env, 'student');
  if (!a) return null;
  const st = await env.DB.prepare('SELECT id,name,grade,scode,sub_plan,sub_until,sub_grade FROM students WHERE id=? AND deleted=0').bind(a.ref).first();
  if (!st) return null;
  if (!st.scode) {
    const sc = await uniqScode(env);
    await env.DB.prepare('UPDATE students SET scode=? WHERE id=? AND scode IS NULL').bind(sc, st.id).run();
    st.scode = sc;
  }
  return st;
}
/* جهاز الطالب: سجل طالب بدون اسم/رقم، برمز سري عشوائي. كود الطالب للتعريف فقط. */
async function subDevice(req, env) {
  if (!(await rate(env, req, 'subdev', 40))) return j({ ok: false, error: 'rate' }, 429);
  const have = await studentOf(req, env);
  if (have) return j({ ok: true, sid: have.id, scode: have.scode, existing: true });
  const b = await body(req);
  const id = 'st_' + crypto.randomUUID().replace(/-/g, '').slice(0, 20);
  const sc = await uniqScode(env);
  await env.DB.prepare('INSERT INTO students(id,name,phone,grade,consent,device,created_at,last_seen,prog,deleted,scode) VALUES(?,?,?,?,?,?,?,?,?,0,?)')
    .bind(id, 'طالب', '', s(b.grade || 'g2', 4), 0, 'anon', now(), now(), '{}', sc).run();
  const tok = await mint(env, 'student', id, 365);
  return j({ ok: true, token: tok, sid: id, scode: sc });
}
function subView(st) { const u = Number(st.sub_until || 0); return { active: u > now(), plan: st.sub_plan || '', until: u }; }
async function subMe(req, env) {
  const st = await studentOf(req, env);
  if (!st) return j({ ok: false, error: 'auth' }, 401);
  const rq = await env.DB.prepare('SELECT id,plan,price,days,status,created_at,activated_at FROM sub_requests WHERE student_id=? ORDER BY created_at DESC LIMIT 5').bind(st.id).all();
  return j(Object.assign({ ok: true, scode: st.scode, requests: rq.results || [] }, subView(st)));
}
async function subRequest(req, env) {
  const st = await studentOf(req, env);
  if (!st) return j({ ok: false, error: 'auth' }, 401);
  if (!(await rate(env, req, 'subreq', 20))) return j({ ok: false, error: 'rate' }, 429);
  const b = await body(req);
  const cfg = await subCfg(env);
  const plan = s(b.plan, 4);
  if (!['m', 'y'].includes(plan) || !cfg.plans[plan]) return j({ ok: false, error: 'plan' }, 400);
  const open = await env.DB.prepare("SELECT id,status,plan,price,days,created_at FROM sub_requests WHERE student_id=? AND plan=? AND status IN ('pending','paid')").bind(st.id, plan).first();
  if (open) return j({ ok: true, request: open, again: true });
  const id = 'rq_' + crypto.randomUUID().replace(/-/g, '').slice(0, 18);
  const p = cfg.plans[plan];
  const name = s(b.name, 40);
  await env.DB.prepare('INSERT INTO sub_requests(id,student_id,scode,name,plan,price,days,status,created_at) VALUES(?,?,?,?,?,?,?,?,?)')
    .bind(id, st.id, st.scode, name, plan, p.price, p.days, 'pending', now()).run();
  try { const pn = pushNotify(env).catch(() => []); if (globalThis.__ctx && globalThis.__ctx.waitUntil) globalThis.__ctx.waitUntil(pn); } catch (e) {}
  return j({ ok: true, request: { id, status: 'pending', plan, price: p.price, days: p.days, created_at: now() } });
}
async function redFailKey(sid) { return 'redfail|' + sid + '|' + Math.floor(now() / 3600000); }
async function subRedeem(req, env) {
  const st = await studentOf(req, env);
  if (!st) return j({ ok: false, error: 'auth' }, 401);
  if (!(await rate(env, req, 'subred', 20))) return j({ ok: false, error: 'rate' }, 429);
  const fk = await redFailKey(st.id);
  const fr = await env.DB.prepare('SELECT n FROM rl WHERE k=?').bind(fk).first();
  if (fr && fr.n >= 8) return j({ ok: false, error: 'locked' }, 429);
  const fail = async (err, status) => {
    await env.DB.prepare('INSERT INTO rl(k,n,exp) VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=n+1').bind(fk, now() + 3600000).run();
    return j({ ok: false, error: err }, status);
  };
  const b = await body(req);
  const code = s(b.code, 24).toUpperCase().replace(/[\s]+/g, '');
  if (code.length < 6) return await fail('code', 400);
  const row = await env.DB.prepare('SELECT * FROM codes WHERE code=?').bind(code).first();
  if (!row || row.revoked) return await fail('bad_code', 404);
  if (row.request_id) {
    const rq = await env.DB.prepare('SELECT student_id,status FROM sub_requests WHERE id=?').bind(row.request_id).first();
    if (!rq || rq.status === 'cancelled') return await fail('bad_code', 404);
    if (rq.student_id !== st.id) return await fail('wrong_account', 403);
  }
  if (row.used_by) {
    if (row.used_by === st.id) return j(Object.assign({ ok: true, again: true, plan: row.plan, days: row.days }, subView(st)));
    return await fail('used', 409);
  }
  const claim = await env.DB.prepare('UPDATE codes SET used_by=?, used_at=? WHERE id=? AND used_by IS NULL AND revoked=0').bind(st.id, now(), row.id).run();
  if (!claim.meta || claim.meta.changes !== 1) {
    const again = await env.DB.prepare('SELECT used_by FROM codes WHERE id=?').bind(row.id).first();
    if (again && again.used_by === st.id) return j(Object.assign({ ok: true, again: true, plan: row.plan, days: row.days }, subView(st)));
    return await fail('used', 409);
  }
  const start = Math.max(now(), Number(st.sub_until || 0));
  const until = start + Number(row.days) * 86400000;
  await env.DB.prepare('UPDATE students SET sub_plan=?, sub_until=?, sub_grade=? WHERE id=?').bind(row.plan, until, st.grade || 'any', st.id).run();
  await env.DB.prepare('INSERT INTO sub_events(id,student_id,code_id,kind,plan,starts_at,ends_at,at) VALUES(?,?,?,?,?,?,?,?)')
    .bind('ev_' + crypto.randomUUID().replace(/-/g, '').slice(0, 16), st.id, row.id, 'activate', row.plan, start, until, now()).run();
  if (row.request_id) await env.DB.prepare("UPDATE sub_requests SET status='activated', activated_at=? WHERE id=?").bind(now(), row.request_id).run();
  return j({ ok: true, active: true, plan: row.plan, days: row.days, starts: start, until });
}
async function adminRequests(req, env) {
  const rows = await env.DB.prepare('SELECT r.id,r.scode,r.name,r.plan,r.price,r.days,r.status,r.created_at,r.paid_at,r.activated_at,c.code,c.used_at,c.revoked FROM sub_requests r LEFT JOIN codes c ON c.id=r.code_id ORDER BY r.created_at DESC LIMIT 300').all();
  const counts = { pending: 0, paid: 0, activated: 0, cancelled: 0 };
  for (const r of (rows.results || [])) if (counts[r.status] != null) counts[r.status]++;
  return j({ ok: true, requests: rows.results || [], counts });
}
async function adminRequestPaid(req, env) {
  const b = await body(req);
  const id = s(b.id, 40);
  const r = await env.DB.prepare('SELECT * FROM sub_requests WHERE id=?').bind(id).first();
  if (!r) return j({ ok: false, error: 'missing' }, 404);
  if (r.status === 'cancelled' || r.status === 'activated') return j({ ok: false, error: 'state', status: r.status }, 409);
  if (r.status === 'paid' && r.code_id) {
    const c = await env.DB.prepare('SELECT code FROM codes WHERE id=?').bind(r.code_id).first();
    return j({ ok: true, again: true, code: c && c.code });
  }
  const claim = await env.DB.prepare("UPDATE sub_requests SET status='paid', paid_at=? WHERE id=? AND status='pending'").bind(now(), id).run();
  if (!claim.meta || claim.meta.changes !== 1) {
    const r2 = await env.DB.prepare('SELECT code_id FROM sub_requests WHERE id=?').bind(id).first();
    const c = r2 && r2.code_id ? await env.DB.prepare('SELECT code FROM codes WHERE id=?').bind(r2.code_id).first() : null;
    return j({ ok: true, again: true, code: c && c.code });
  }
  let code = genCode(r.plan), tries = 0;
  while ((await env.DB.prepare('SELECT id FROM codes WHERE code=?').bind(code).first()) && ++tries < 5) code = genCode(r.plan);
  const cid = 'k_' + crypto.randomUUID().replace(/-/g, '').slice(0, 20);
  await env.DB.prepare('INSERT INTO codes(id,code,plan,days,grade,note,created_at,revoked,request_id) VALUES(?,?,?,?,?,?,?,0,?)')
    .bind(cid, code, r.plan, r.days, 'any', ('طلب ' + r.scode + ' ' + (r.name || '')).slice(0, 120), now(), id).run();
  await env.DB.prepare('UPDATE sub_requests SET code_id=? WHERE id=?').bind(cid, id).run();
  return j({ ok: true, code, days: r.days, plan: r.plan });
}
async function adminRequestActivate(req, env) {
  const b = await body(req);
  const id = s(b.id, 40);
  const r = await env.DB.prepare('SELECT * FROM sub_requests WHERE id=?').bind(id).first();
  if (!r) return j({ ok: false, error: 'missing' }, 404);
  if (r.status === 'activated') return j({ ok: true, again: true });
  if (r.status === 'cancelled') return j({ ok: false, error: 'state', status: r.status }, 409);
  const st = await env.DB.prepare('SELECT id,grade,sub_until FROM students WHERE id=? AND deleted=0').bind(r.student_id).first();
  if (!st) return j({ ok: false, error: 'gone' }, 404);
  const claim = await env.DB.prepare("UPDATE sub_requests SET status='activated', activated_at=? WHERE id=? AND status IN ('pending','paid')").bind(now(), id).run();
  if (!claim.meta || claim.meta.changes !== 1) return j({ ok: true, again: true });
  if (r.code_id) await env.DB.prepare('UPDATE codes SET revoked=1 WHERE id=? AND used_by IS NULL').bind(r.code_id).run();
  const start = Math.max(now(), Number(st.sub_until || 0));
  const until = start + Number(r.days) * 86400000;
  await env.DB.prepare('UPDATE students SET sub_plan=?, sub_until=?, sub_grade=? WHERE id=?').bind(r.plan, until, st.grade || 'any', st.id).run();
  await env.DB.prepare('INSERT INTO sub_events(id,student_id,code_id,kind,plan,starts_at,ends_at,at) VALUES(?,?,?,?,?,?,?,?)')
    .bind('ev_' + crypto.randomUUID().replace(/-/g, '').slice(0, 16), st.id, r.code_id || null, 'admin_activate', r.plan, start, until, now()).run();
  return j({ ok: true, plan: r.plan, starts: start, until });
}
async function adminRequestCancel(req, env) {
  const b = await body(req);
  const id = s(b.id, 40);
  const r = await env.DB.prepare('SELECT status,code_id FROM sub_requests WHERE id=?').bind(id).first();
  if (!r) return j({ ok: false, error: 'missing' }, 404);
  if (r.status === 'activated') return j({ ok: false, error: 'state' }, 409);
  await env.DB.prepare("UPDATE sub_requests SET status='cancelled' WHERE id=?").bind(id).run();
  if (r.code_id) await env.DB.prepare('UPDATE codes SET revoked=1 WHERE id=? AND used_by IS NULL').bind(r.code_id).run();
  return j({ ok: true });
}
async function adminRequestEnd(req, env) {
  const b = await body(req);
  const id = s(b.id, 40);
  const r = await env.DB.prepare('SELECT * FROM sub_requests WHERE id=?').bind(id).first();
  if (!r) return j({ ok: false, error: 'missing' }, 404);
  if (r.status === 'ended') return j({ ok: true, again: true });
  if (r.status !== 'activated') return j({ ok: false, error: 'state', status: r.status }, 409);
  await env.DB.prepare("UPDATE sub_requests SET status='ended' WHERE id=? AND status='activated'").bind(id).run();
  await env.DB.prepare('UPDATE students SET sub_until=0 WHERE id=?').bind(r.student_id).run();
  const t = now();
  await env.DB.prepare('INSERT INTO sub_events(id,student_id,code_id,kind,plan,starts_at,ends_at,at) VALUES(?,?,?,?,?,?,?,?)')
    .bind('ev_' + crypto.randomUUID().replace(/-/g, '').slice(0, 16), r.student_id, r.code_id || null, 'admin_end', r.plan, t, t, t).run();
  return j({ ok: true });
}
async function adminRequestExtend(req, env) {
  const b = await body(req);
  const id = s(b.id, 40);
  const r = await env.DB.prepare('SELECT * FROM sub_requests WHERE id=?').bind(id).first();
  if (!r) return j({ ok: false, error: 'missing' }, 404);
  if (r.status !== 'activated') return j({ ok: false, error: 'state', status: r.status }, 409);
  const st = await env.DB.prepare('SELECT id,grade,sub_until FROM students WHERE id=? AND deleted=0').bind(r.student_id).first();
  if (!st) return j({ ok: false, error: 'gone' }, 404);
  let days = parseInt(b.days, 10);
  if (!(days > 0 && days <= 3660)) days = Number(r.days) || 30;
  const start = Math.max(now(), Number(st.sub_until || 0));
  const until = start + days * 86400000;
  await env.DB.prepare('UPDATE students SET sub_plan=?, sub_until=?, sub_grade=? WHERE id=?').bind(r.plan, until, st.grade || 'any', st.id).run();
  await env.DB.prepare('INSERT INTO sub_events(id,student_id,code_id,kind,plan,starts_at,ends_at,at) VALUES(?,?,?,?,?,?,?,?)')
    .bind('ev_' + crypto.randomUUID().replace(/-/g, '').slice(0, 16), st.id, null, 'admin_extend', r.plan, start, until, now()).run();
  return j({ ok: true, until });
}
async function adminSubTransfer(req, env) {
  const b = await body(req);
  const from = await env.DB.prepare('SELECT id,sub_plan,sub_until,sub_grade FROM students WHERE scode=? AND deleted=0').bind(s(b.from, 20).toUpperCase()).first();
  const to = await env.DB.prepare('SELECT id,sub_until FROM students WHERE scode=? AND deleted=0').bind(s(b.to, 20).toUpperCase()).first();
  if (!from || !to || from.id === to.id) return j({ ok: false, error: 'missing' }, 404);
  if (!(Number(from.sub_until) > now())) return j({ ok: false, error: 'nosub' }, 409);
  const until = Math.max(Number(to.sub_until || 0), Number(from.sub_until));
  await env.DB.prepare('UPDATE students SET sub_plan=?, sub_until=?, sub_grade=? WHERE id=?').bind(from.sub_plan, until, from.sub_grade || 'any', to.id).run();
  await env.DB.prepare('UPDATE students SET sub_until=0 WHERE id=?').bind(from.id).run();
  const t = now();
  for (const [sid, kind] of [[from.id, 'transfer_out'], [to.id, 'transfer_in']])
    await env.DB.prepare('INSERT INTO sub_events(id,student_id,code_id,kind,plan,starts_at,ends_at,at) VALUES(?,?,?,?,?,?,?,?)')
      .bind('ev_' + crypto.randomUUID().replace(/-/g, '').slice(0, 16), sid, null, kind, from.sub_plan, t, until, t).run();
  return j({ ok: true, until });
}


/* ---------- الدروس المقفولة: الأسئلة بتتسلّم من السيرفر لمشترك نشط (أو ميس سالي) فقط ---------- */
const SEED_HASH = 'b7a997d14dfc499e0a77af99b73c3496844c625e5554e6ef55518a977d39e827';
async function lessonsEntitled(req, env) {
  const a = await auth(req, env, null);
  if (!a) return false;
  if (a.role === 'admin') return true;
  if (a.role !== 'student') return false;
  const st = await env.DB.prepare('SELECT sub_until FROM students WHERE id=? AND deleted=0').bind(a.ref).first();
  return !!st && Number(st.sub_until || 0) + 86400000 > now(); /* يوم سماح */
}
async function lessonsGet(req, env, url) {
  if (!(await rate(env, req, 'lessons', 120))) return j({ ok: false, error: 'rate' }, 429);
  if (!(await lessonsEntitled(req, env))) return j({ ok: false, error: 'locked' }, 403);
  const g = url.searchParams.get('grade') || '', w = url.searchParams.get('w');
  if (!['g1', 'g2'].includes(g)) return j({ ok: false, error: 'grade' }, 400);
  if (w == null) {
    const man = await meta(env, 'lessons:manifest');
    return j({ ok: true, grade: g, manifest: man ? JSON.parse(man)[g] || {} : {} });
  }
  if (!/^\d{1,2}$/.test(w)) return j({ ok: false, error: 'w' }, 400);
  const v = await meta(env, 'lesson:' + g + ':' + w);
  if (!v) return j({ ok: false, error: 'none' }, 404);
  return new Response(v, { status: 200, headers: Object.assign({ 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }, CORS) });
}
async function lessonsSeed(req, env) {
  const tk = req.headers.get('x-seed') || '';
  if (!tk || (await sha256hex(tk)) !== SEED_HASH) return j({ ok: false, error: 'seed' }, 403);
  const b = await req.json().catch(() => null);
  if (!b || !/^(g1|g2):\d{1,2}$/.test(b.k || '') && b.k !== 'manifest' || typeof b.v !== 'string') return j({ ok: false, error: 'bad' }, 400);
  await setMeta(env, b.k === 'manifest' ? 'lessons:manifest' : 'lesson:' + b.k, b.v);
  return j({ ok: true, k: b.k, n: b.v.length });
}


/* ---------- إشعار الموبايل (Web Push بدون محتوى) لما يجي طلب اشتراك جديد ---------- */
function b64uToBuf(x) { x = x.replace(/-/g, '+').replace(/_/g, '/'); while (x.length % 4) x += '='; const b = atob(x); const u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
async function vapidKeys(env) {
  let v = await meta(env, 'push:vapid');
  if (v) return JSON.parse(v);
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const priv = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const o = { priv, pub: b64url(pub) };
  await setMeta(env, 'push:vapid', JSON.stringify(o));
  return o;
}
async function pushSubs(env) { try { return JSON.parse((await meta(env, 'push:subs')) || '[]'); } catch (e) { return []; } }
async function pushSendOne(env, endpoint, keys) {
  const u = new URL(endpoint);
  const key = await crypto.subtle.importKey('jwk', keys.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const enc = new TextEncoder();
  const h = b64url(enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const pl = b64url(enc.encode(JSON.stringify({ aud: u.origin, exp: Math.floor(now() / 1000) + 12 * 3600, sub: 'https://sally-history-journey.pages.dev' })));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(h + '.' + pl)));
  const jwt = h + '.' + pl + '.' + b64url(sig);
  const r = await fetch(endpoint, { method: 'POST', headers: { Authorization: 'vapid t=' + jwt + ', k=' + keys.pub, TTL: '86400', Urgency: 'high', 'Content-Length': '0' } });
  return r.status;
}
async function pushNotify(env) {
  const subs = await pushSubs(env); if (!subs.length) return [];
  const keys = await vapidKeys(env); const out = []; const keep = [];
  for (const sb of subs) {
    let st = 0; try { st = await pushSendOne(env, sb.endpoint, keys); } catch (e) { st = -1; }
    out.push(st);
    if (st !== 404 && st !== 410) keep.push(sb);
  }
  if (keep.length !== subs.length) await setMeta(env, 'push:subs', JSON.stringify(keep));
  return out;
}
async function pushAdmin(req, env, p) {
  if (p === '/api/admin/push/key' && req.method === 'GET') { const k = await vapidKeys(env); return j({ ok: true, pub: k.pub, n: (await pushSubs(env)).length }); }
  if (p === '/api/admin/push/sub' && req.method === 'POST') {
    const b = await body(req); const ep = s(b.endpoint, 600);
    if (!/^https:\/\//.test(ep)) return j({ ok: false, error: 'endpoint' }, 400);
    let subs = (await pushSubs(env)).filter(x => x.endpoint !== ep); subs.push({ endpoint: ep, at: now() }); subs = subs.slice(-5);
    await setMeta(env, 'push:subs', JSON.stringify(subs)); return j({ ok: true, n: subs.length });
  }
  if (p === '/api/admin/push/unsub' && req.method === 'POST') {
    const b = await body(req); const ep = s(b.endpoint, 600);
    const subs = (await pushSubs(env)).filter(x => x.endpoint !== ep); await setMeta(env, 'push:subs', JSON.stringify(subs)); return j({ ok: true, n: subs.length });
  }
  if (p === '/api/admin/push/test' && req.method === 'POST') { return j({ ok: true, results: await pushNotify(env) }); }
  return null;
}
export default {
  async fetch(req, env, ctx) {
    globalThis.__ctx = ctx;
    const url = new URL(req.url);
    let p = url.pathname.replace(/\/+$/, '');
    if (p === '') p = '/';
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    try {
      if (p === '/' || p === '/api') return j({ ok: true, service: 'tahadi-api', v: 1, at: now() });
      if (p === '/api/bank' && req.method === 'GET') return await bank(req, env, url);
      if ((p === '/api/reg' || p === '/api/login') && req.method === 'POST') return j({ ok: false, error: 'retired' }, 410);
      if (p === '/api/me' && req.method === 'GET') return await me(req, env);
      if (p === '/api/prog' && req.method === 'POST') return await prog(req, env);
      if (p === '/api/sub/info' && req.method === 'GET') return await subInfo(env);
      if (p === '/api/sub/status' && req.method === 'GET') return await subStatus(req, env);
      if (p === '/api/sub/activate' && req.method === 'POST') return await subActivate(req, env);
      if (p === '/api/sub/device' && req.method === 'POST') return await subDevice(req, env);
      if (p === '/api/sub/me' && req.method === 'GET') return await subMe(req, env);
      if (p === '/api/lessons' && req.method === 'GET') return await lessonsGet(req, env, url);
      if (p === '/api/lessons/seed' && req.method === 'POST') return await lessonsSeed(req, env);
      if (p === '/api/sub/request' && req.method === 'POST') return await subRequest(req, env);
      if (p === '/api/sub/redeem' && req.method === 'POST') return await subRedeem(req, env);
      if (p === '/api/challenge/create' && req.method === 'POST') return await chCreate(req, env);
      if (p === '/api/challenge' && req.method === 'GET') return await chGet(env, url);
      if (p === '/api/challenge/play' && req.method === 'POST') return await chPlay(req, env);
      if (p === '/api/admin/init' && req.method === 'POST') return await adminInit(req, env);

      if (p.startsWith('/api/admin/')) {
        if (p === '/api/admin/login' && req.method === 'POST') return await adminLogin(req, env);
        const a = await auth(req, env, 'admin');
        if (!a) return j({ ok: false, error: 'auth' }, 401);
        if (p.startsWith('/api/admin/push/')) { const pr = await pushAdmin(req, env, p); if (pr) return pr; }
        if (p === '/api/admin/pw' && req.method === 'POST') return await adminPw(req, env);
        if (p === '/api/admin/state' && req.method === 'GET') return await adminState(req, env);
        if (p === '/api/admin/q' && req.method === 'POST') return await adminQ(req, env);
        if (p === '/api/admin/q/del' && req.method === 'POST') return await adminDel(req, env);
        if (p === '/api/admin/q/base' && req.method === 'POST') return await adminDelBase(req, env);
        if (p === '/api/admin/student/del' && req.method === 'POST') return await adminStudentDel(req, env);
        if (p === '/api/admin/export' && req.method === 'GET') return await adminExport(req, env);
        if (p === '/api/admin/subs' && req.method === 'GET') return await adminSubs(req, env);
        if (p === '/api/admin/requests' && req.method === 'GET') return await adminRequests(req, env);
        if (p === '/api/admin/request/paid' && req.method === 'POST') return await adminRequestPaid(req, env);
        if (p === '/api/admin/request/activate' && req.method === 'POST') return await adminRequestActivate(req, env);
        if (p === '/api/admin/request/cancel' && req.method === 'POST') return await adminRequestCancel(req, env);
        if (p === '/api/admin/request/end' && req.method === 'POST') return await adminRequestEnd(req, env);
        if (p === '/api/admin/request/extend' && req.method === 'POST') return await adminRequestExtend(req, env);
        if (p === '/api/admin/sub/transfer' && req.method === 'POST') return await adminSubTransfer(req, env);
        if (p === '/api/admin/code' && req.method === 'POST') return await adminCode(req, env);
        if (p === '/api/admin/code/revoke' && req.method === 'POST') return await adminCodeRevoke(req, env);
        if (p === '/api/admin/sub/grant' && req.method === 'POST') return await adminSubGrant(req, env);
        if (p === '/api/admin/sub/revoke' && req.method === 'POST') return await adminSubRevoke(req, env);
        if (p === '/api/admin/settings' && req.method === 'POST') return await adminSettings(req, env);
      }
      return j({ ok: false, error: 'not_found' }, 404);
    } catch (e) {
      return j({ ok: false, error: 'server_error', detail: String((e && e.message) || e) }, 500);
    }
  }
};
