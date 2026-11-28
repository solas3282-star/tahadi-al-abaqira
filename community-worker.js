// مجتمع العباقرة — Cloudflare Worker (D1)
// كل حساب XP والمستوى يتم هنا على الخادم فقط. لا يوجد أي endpoint يقبل XP أو مستوى من العميل.

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'content-type, authorization',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
};
const GRADES = ['g1', 'g2'];
const AVATARS = ['owl', 'lion', 'falcon', 'fox', 'cat', 'dragon', 'robot', 'star', 'rocket', 'crown'];
const CODE_CHARS = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

// ---- معايير النقاط (معلنة) ----
const XP_LESSON_MAX = 100;   // أفضل نسبة نجاح × 100
const XP_LESSON_DONE = 50;   // مكافأة مرة واحدة عند 60% فأكثر
const XP_UNIT_DONE = 100;    // مكافأة مرة واحدة لكل وحدة
const PASS = 0.6;
const DAILY_XP_CAP = 3000;
const MAX_WORLD = 199, MAX_UNIT = 49;

// ---- حدود منع الإساءة ----
const LIMITS = {
  progress: [40, 3600],       // 40 طلبًا في الساعة
  fr_send: [20, 86400],       // 20 طلب صداقة يوميًا
  search: [60, 3600],
  report: [10, 86400],
  group_create: [5, 86400],
  invite: [40, 86400],
  join: [10, 3600],           // لكل IP يُقيَّد خارجيًا؛ هنا حماية عامة
};

const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json; charset=utf-8', ...CORS } });
const err = (m, s = 400) => json({ ok: false, error: m }, s);
const now = () => Date.now();

async function sha256(s) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}
function randHex(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return [...a].map(x => x.toString(16).padStart(2, '0')).join(''); }
function randCode() { const a = new Uint8Array(8); crypto.getRandomValues(a); return [...a].map(x => CODE_CHARS[x % CODE_CHARS.length]).join(''); }

export const levelOf = xp => Math.floor(Math.sqrt(Math.max(0, xp) / 100)) + 1;
export const nextLevelXp = lv => 100 * lv * lv;

// بداية اليوم/الأسبوع بتوقيت القاهرة (الأسبوع يبدأ السبت)
function cairoOffsetMs(ts) {
  const d = new Date(ts);
  const p = new Intl.DateTimeFormat('en-US', { timeZone: 'Africa/Cairo', hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }).formatToParts(d).reduce((a, x) => (a[x.type] = x.value, a), {});
  return Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second) - Math.floor(ts / 1000) * 1000;
}
export function periodStart(period, ts = now()) {
  if (period === 'all') return 0;
  const off = cairoOffsetMs(ts);
  const local = new Date(ts + off);
  let dayStartLocal = Date.UTC(local.getUTCFullYear(), local.getUTCMonth(), local.getUTCDate());
  if (period === 'week') dayStartLocal -= ((local.getUTCDay() + 1) % 7) * 86400000; // السبت=0
  return dayStartLocal - off;
}

function validNick(n) {
  if (typeof n !== 'string') return 'الاسم المستعار مطلوب';
  n = n.trim().replace(/\s+/g, ' ');
  if (n.length < 3 || n.length > 20) return 'الاسم المستعار من 3 إلى 20 حرفًا';
  if (!/^[\u0621-\u064Aa-zA-Z0-9_ ]+$/.test(n)) return 'يسمح بالحروف والأرقام والمسافة و _ فقط';
  if ((n.match(/[0-9\u0660-\u0669]/g) || []).length >= 6) return 'لا تضع رقم تليفون أو أرقامًا طويلة في الاسم المستعار';
  return null;
}

async function rate(env, uid, action) {
  const [max, win] = LIMITS[action];
  const since = now() - win * 1000;
  const r = await env.DB.prepare('SELECT COUNT(*) c FROM rate_log WHERE user_id=? AND action=? AND ts>?').bind(uid, action, since).first();
  if (r.c >= max) return false;
  await env.DB.prepare('INSERT INTO rate_log(user_id,action,ts) VALUES(?,?,?)').bind(uid, action, now()).run();
  if (Math.random() < 0.02) await env.DB.prepare('DELETE FROM rate_log WHERE ts<?').bind(now() - 2 * 86400000).run();
  return true;
}

async function auth(req, env) {
  const h = req.headers.get('authorization') || '';
  const t = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  if (t.length < 32) return null;
  const u = await env.DB.prepare('SELECT * FROM users WHERE token_hash=?').bind(await sha256(t)).first();
  if (u) await env.DB.prepare('UPDATE users SET last_seen=? WHERE id=?').bind(now(), u.id).run();
  return u;
}

const pair = (a, b) => (a < b ? [a, b] : [b, a]);
async function areFriends(env, a, b) { const [x, y] = pair(a, b); return !!(await env.DB.prepare('SELECT 1 FROM friends WHERE user_a=? AND user_b=?').bind(x, y).first()); }
async function blockedEither(env, a, b) { return !!(await env.DB.prepare('SELECT 1 FROM blocks WHERE (blocker_id=? AND blocked_id=?) OR (blocker_id=? AND blocked_id=?)').bind(a, b, b, a).first()); }

async function statsOf(env, uid) {
  return (await env.DB.prepare('SELECT xp,lessons_done,units_done,quizzes FROM user_stats WHERE user_id=?').bind(uid).first()) || { xp: 0, lessons_done: 0, units_done: 0, quizzes: 0 };
}
function levelInfo(xp) {
  const lv = levelOf(xp), lo = 100 * (lv - 1) * (lv - 1), hi = nextLevelXp(lv);
  return { level: lv, xp, level_from: lo, level_to: hi, pct_to_next: Math.round(((xp - lo) / (hi - lo)) * 100) };
}
function publicCard(u, s, canSee) {
  const base = { id: u.id, nickname: u.nickname, avatar: u.avatar, grade: u.grade };
  if (!canSee) return { ...base, hidden: true };
  return { ...base, ...levelInfo(s.xp), lessons_done: s.lessons_done, units_done: s.units_done, quizzes: s.quizzes };
}
async function meObj(env, u) {
  const s = await statsOf(env, u.id);
  return { id: u.id, nickname: u.nickname, avatar: u.avatar, grade: u.grade, friend_code: u.friend_code, show_progress: !!u.show_progress, searchable: !!u.searchable, ...levelInfo(s.xp), lessons_done: s.lessons_done, units_done: s.units_done, quizzes: s.quizzes };
}

async function friendIds(env, uid) {
  const r = await env.DB.prepare('SELECT user_a a,user_b b FROM friends WHERE user_a=? OR user_b=?').bind(uid, uid).all();
  return r.results.map(x => (x.a === uid ? x.b : x.a));
}

// ---------------- المسارات ----------------
async function join(req, env) {
  const b = await req.json().catch(() => ({}));
  const e = validNick(b.nickname); if (e) return err(e);
  const nick = b.nickname.trim().replace(/\s+/g, ' ');
  const avatar = AVATARS.includes(b.avatar) ? b.avatar : 'owl';
  const grade = GRADES.includes(b.grade) ? b.grade : 'g2';
  if (await env.DB.prepare('SELECT 1 FROM users WHERE nick_lower=?').bind(nick.toLowerCase()).first()) return err('هذا الاسم مستخدم، اختر اسمًا آخر', 409);
  const token = randHex(32), th = await sha256(token), t = now();
  let code = randCode();
  for (let i = 0; i < 5 && await env.DB.prepare('SELECT 1 FROM users WHERE friend_code=?').bind(code).first(); i++) code = randCode();
  try {
    const r = await env.DB.prepare('INSERT INTO users(nickname,nick_lower,avatar,grade,friend_code,token_hash,created_at,last_seen) VALUES(?,?,?,?,?,?,?,?)').bind(nick, nick.toLowerCase(), avatar, grade, code, th, t, t).run();
    const id = r.meta.last_row_id;
    await env.DB.prepare('INSERT INTO user_stats(user_id) VALUES(?)').bind(id).run();
    const u = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
    return json({ ok: true, token, me: await meObj(env, u) });
  } catch (x) { return err('تعذر إنشاء الحساب، حاول مرة أخرى', 409); }
}

async function settings(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const sets = [], vals = [];
  if (b.avatar !== undefined) { if (!AVATARS.includes(b.avatar)) return err('صورة غير صالحة'); sets.push('avatar=?'); vals.push(b.avatar); }
  if (b.grade !== undefined) { if (!GRADES.includes(b.grade)) return err('صف غير صالح'); sets.push('grade=?'); vals.push(b.grade); }
  if (b.show_progress !== undefined) { sets.push('show_progress=?'); vals.push(b.show_progress ? 1 : 0); }
  if (b.searchable !== undefined) { sets.push('searchable=?'); vals.push(b.searchable ? 1 : 0); }
  if (!sets.length) return err('لا تغيير');
  await env.DB.prepare(`UPDATE users SET ${sets.join(',')} WHERE id=?`).bind(...vals, u.id).run();
  return json({ ok: true, me: await meObj(env, await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(u.id).first()) });
}

// تسجيل التقدم — الخادم هو من يحسب XP. العميل يرسل فقط (الصف، رقم الدرس، النسبة).
async function progress(req, env, u) {
  const b = await req.json().catch(() => ({}));
  if (!(await rate(env, u.id, 'progress'))) return err('طلبات كثيرة، حاول لاحقًا', 429);
  if (!GRADES.includes(b.grade)) return err('صف غير صالح');
  const t = now(), dayStart = periodStart('day', t);
  const used = (await env.DB.prepare("SELECT COALESCE(SUM(delta),0) s FROM xp_events WHERE user_id=? AND ts>=?").bind(u.id, dayStart).first()).s;
  let room = Math.max(0, DAILY_XP_CAP - used), gained = 0, lessonsNew = 0, unitsNew = 0;
  const events = [];
  const award = (n, reason) => { const g = Math.min(n, room); if (g > 0) { room -= g; gained += g; events.push([g, reason]); } return g; };

  if (b.world !== undefined) {
    const w = b.world, pct = Number(b.pct);
    if (!Number.isInteger(w) || w < 0 || w > MAX_WORLD) return err('درس غير صالح');
    if (!(pct >= 0 && pct <= 1)) return err('نسبة غير صالحة');
    const p = Math.round(pct * 1000) / 1000;
    const row = await env.DB.prepare('SELECT best_pct,completed FROM lesson_progress WHERE user_id=? AND grade=? AND world=?').bind(u.id, b.grade, w).first();
    const oldBest = row ? row.best_pct : 0;
    if (!row) await env.DB.prepare('INSERT INTO lesson_progress(user_id,grade,world,best_pct,completed,updated_at) VALUES(?,?,?,?,?,?)').bind(u.id, b.grade, w, p, p >= PASS ? 1 : 0, t).run();
    if (p > oldBest) {
      const diff = Math.round(p * XP_LESSON_MAX) - Math.round(oldBest * XP_LESSON_MAX);
      if (diff > 0) award(diff, 'lesson');
      const nowDone = p >= PASS ? 1 : 0;
      await env.DB.prepare('UPDATE lesson_progress SET best_pct=?,completed=?,updated_at=? WHERE user_id=? AND grade=? AND world=?').bind(p, nowDone, t, u.id, b.grade, w).run();
      if (nowDone && !(row && row.completed)) { award(XP_LESSON_DONE, 'lesson_done'); lessonsNew = 1; }
    }
  }
  if (Array.isArray(b.units)) {
    for (const un of b.units.slice(0, 20)) {
      if (!Number.isInteger(un) || un < 0 || un > MAX_UNIT) continue;
      const r = await env.DB.prepare('INSERT OR IGNORE INTO unit_progress(user_id,grade,unit,done_at) VALUES(?,?,?,?)').bind(u.id, b.grade, un, t).run();
      if (r.meta.changes) { award(XP_UNIT_DONE, 'unit'); unitsNew++; }
    }
  }
  for (const [g, why] of events) await env.DB.prepare('INSERT INTO xp_events(user_id,grade,delta,reason,ts) VALUES(?,?,?,?,?)').bind(u.id, b.grade, g, why, t).run();
  await env.DB.prepare('UPDATE user_stats SET xp=xp+?, lessons_done=lessons_done+?, units_done=units_done+?, quizzes=quizzes+? WHERE user_id=?').bind(gained, lessonsNew, unitsNew, b.world !== undefined ? 1 : 0, u.id).run();
  const before = levelOf((await statsOf(env, u.id)).xp - gained);
  const me = await meObj(env, u);
  if (gained > 0) await afterProgress(env, u, events, before, me.level);
  return json({ ok: true, gained, level_up: me.level > before, capped: room === 0 && gained === 0 && used >= DAILY_XP_CAP, me });
}

async function search(url, env, u) {
  if (!(await rate(env, u.id, 'search'))) return err('طلبات كثيرة', 429);
  const q = (url.searchParams.get('q') || '').trim().toLowerCase();
  if (q.length < 2) return json({ ok: true, results: [] });
  const esc = q.replace(/[%_\\]/g, m => '\\' + m);
  const r = await env.DB.prepare("SELECT id,nickname,avatar,grade FROM users WHERE nick_lower LIKE ? ESCAPE '\\' AND searchable=1 AND id<>? AND id NOT IN (SELECT blocked_id FROM blocks WHERE blocker_id=?) AND id NOT IN (SELECT blocker_id FROM blocks WHERE blocked_id=?) LIMIT 15").bind(esc + '%', u.id, u.id, u.id).all();
  const out = [];
  for (const x of r.results) {
    const fr = await areFriends(env, u.id, x.id);
    const pend = await env.DB.prepare("SELECT from_id FROM friend_requests WHERE status='pending' AND ((from_id=? AND to_id=?) OR (from_id=? AND to_id=?))").bind(u.id, x.id, x.id, u.id).first();
    out.push({ ...x, relation: fr ? 'friend' : pend ? (pend.from_id === u.id ? 'sent' : 'received') : 'none' });
  }
  return json({ ok: true, results: out });
}

async function sendRequest(req, env, u) {
  const b = await req.json().catch(() => ({}));
  let target = null;
  if (typeof b.code === 'string' && b.code.trim()) target = await env.DB.prepare('SELECT * FROM users WHERE friend_code=?').bind(b.code.trim().toUpperCase()).first();
  else if (Number.isInteger(b.id)) target = await env.DB.prepare('SELECT * FROM users WHERE id=? AND searchable=1').bind(b.id).first();
  if (!target) return err('لم يتم العثور على المستخدم', 404);
  if (target.id === u.id) return err('لا يمكنك إضافة نفسك');
  if (await blockedEither(env, u.id, target.id)) return err('لا يمكن إرسال الطلب لهذا المستخدم', 403);
  if (await areFriends(env, u.id, target.id)) return err('أنتما أصدقاء بالفعل', 409);
  if (!(await rate(env, u.id, 'fr_send'))) return err('وصلت للحد اليومي لطلبات الصداقة', 429);
  // طلب معاكس معلّق = قبول تلقائي
  const rev = await env.DB.prepare("SELECT id FROM friend_requests WHERE from_id=? AND to_id=? AND status='pending'").bind(target.id, u.id).first();
  if (rev) return acceptRequest(env, u, rev.id);
  const ex = await env.DB.prepare('SELECT id,status FROM friend_requests WHERE from_id=? AND to_id=?').bind(u.id, target.id).first();
  if (ex && ex.status === 'pending') return err('الطلب مُرسل بالفعل', 409);
  if (ex && ex.status === 'declined') return err('لا يمكن إعادة إرسال الطلب الآن', 409);
  if (ex) await env.DB.prepare("UPDATE friend_requests SET status='pending',created_at=? WHERE id=?").bind(now(), ex.id).run();
  else await env.DB.prepare('INSERT INTO friend_requests(from_id,to_id,created_at) VALUES(?,?,?)').bind(u.id, target.id, now()).run();
  await notify(env, target.id, 'friend_request', { user: u.id, nickname: u.nickname });
  return json({ ok: true, to: { id: target.id, nickname: target.nickname, avatar: target.avatar } });
}

async function acceptRequest(env, u, id) {
  const r = await env.DB.prepare("SELECT * FROM friend_requests WHERE id=? AND to_id=? AND status='pending'").bind(id, u.id).first();
  if (!r) return err('الطلب غير موجود', 404);
  if (await blockedEither(env, u.id, r.from_id)) return err('غير متاح', 403);
  const [a, b] = pair(u.id, r.from_id);
  await env.DB.batch([
    env.DB.prepare("UPDATE friend_requests SET status='accepted' WHERE id=?").bind(id),
    env.DB.prepare('INSERT OR IGNORE INTO friends(user_a,user_b,created_at) VALUES(?,?,?)').bind(a, b, now()),
  ]);
  await notify(env, r.from_id, 'friend_accepted', { user: u.id, nickname: u.nickname });
  return json({ ok: true, accepted: true });
}

async function respond(req, env, u) {
  const b = await req.json().catch(() => ({}));
  if (!Number.isInteger(b.id)) return err('طلب غير صالح');
  if (b.accept) return acceptRequest(env, u, b.id);
  const r = await env.DB.prepare("UPDATE friend_requests SET status='declined' WHERE id=? AND to_id=? AND status='pending'").bind(b.id, u.id).run();
  return r.meta.changes ? json({ ok: true }) : err('الطلب غير موجود', 404);
}
async function cancel(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const r = await env.DB.prepare("UPDATE friend_requests SET status='cancelled' WHERE id=? AND from_id=? AND status='pending'").bind(b.id, u.id).run();
  return r.meta.changes ? json({ ok: true }) : err('الطلب غير موجود', 404);
}
async function removeFriend(req, env, u) {
  const b = await req.json().catch(() => ({}));
  if (!Number.isInteger(b.id)) return err('طلب غير صالح');
  const [x, y] = pair(u.id, b.id);
  const r = await env.DB.prepare('DELETE FROM friends WHERE user_a=? AND user_b=?').bind(x, y).run();
  await env.DB.prepare("UPDATE friend_requests SET status='cancelled' WHERE status='accepted' AND ((from_id=? AND to_id=?) OR (from_id=? AND to_id=?))").bind(u.id, b.id, b.id, u.id).run();
  return r.meta.changes ? json({ ok: true }) : err('ليس صديقًا', 404);
}
async function block(req, env, u, on) {
  const b = await req.json().catch(() => ({}));
  if (!Number.isInteger(b.id) || b.id === u.id) return err('طلب غير صالح');
  if (!(await env.DB.prepare('SELECT 1 FROM users WHERE id=?').bind(b.id).first())) return err('غير موجود', 404);
  if (on) {
    const [x, y] = pair(u.id, b.id);
    await env.DB.batch([
      env.DB.prepare('INSERT OR IGNORE INTO blocks(blocker_id,blocked_id,created_at) VALUES(?,?,?)').bind(u.id, b.id, now()),
      env.DB.prepare('DELETE FROM friends WHERE user_a=? AND user_b=?').bind(x, y),
      env.DB.prepare("UPDATE friend_requests SET status='cancelled' WHERE status='pending' AND ((from_id=? AND to_id=?) OR (from_id=? AND to_id=?))").bind(u.id, b.id, b.id, u.id),
    ]);
  } else await env.DB.prepare('DELETE FROM blocks WHERE blocker_id=? AND blocked_id=?').bind(u.id, b.id).run();
  return json({ ok: true });
}
async function report(req, env, u) {
  const b = await req.json().catch(() => ({}));
  if (!Number.isInteger(b.id) || b.id === u.id) return err('طلب غير صالح');
  const reason = String(b.reason || '').slice(0, 200).trim();
  if (!reason) return err('اكتب سبب الإبلاغ');
  if (!(await rate(env, u.id, 'report'))) return err('وصلت للحد اليومي', 429);
  await env.DB.prepare('INSERT INTO reports(reporter_id,target_id,reason,created_at) VALUES(?,?,?,?)').bind(u.id, b.id, reason, now()).run();
  return json({ ok: true });
}

async function requests(env, u) {
  const inc = await env.DB.prepare("SELECT r.id,r.created_at,x.id uid,x.nickname,x.avatar,x.grade FROM friend_requests r JOIN users x ON x.id=r.from_id WHERE r.to_id=? AND r.status='pending' AND x.id NOT IN (SELECT blocked_id FROM blocks WHERE blocker_id=?) ORDER BY r.created_at DESC").bind(u.id, u.id).all();
  const out = await env.DB.prepare("SELECT r.id,r.created_at,x.id uid,x.nickname,x.avatar,x.grade FROM friend_requests r JOIN users x ON x.id=r.to_id WHERE r.from_id=? AND r.status='pending' ORDER BY r.created_at DESC").bind(u.id).all();
  return json({ ok: true, incoming: inc.results, outgoing: out.results });
}

async function lastAchievement(env, uid) {
  const l = await env.DB.prepare("SELECT reason,ts FROM xp_events WHERE user_id=? AND reason IN ('lesson_done','unit') ORDER BY ts DESC, id DESC LIMIT 1").bind(uid).first();
  if (!l) return null;
  return { text: l.reason === 'unit' ? 'أكمل وحدة دراسية' : 'أكمل درسًا', ts: l.ts };
}

async function friendsList(env, u) {
  const ids = await friendIds(env, u.id), out = [];
  const wk = periodStart('week');
  for (const id of ids) {
    if (await blockedEither(env, u.id, id)) continue;
    const f = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first(); if (!f) continue;
    const card = publicCard(f, await statsOf(env, id), !!f.show_progress);
    if (!card.hidden) {
      card.last_achievement = await lastAchievement(env, id);
      card.week_xp = (await env.DB.prepare('SELECT COALESCE(SUM(delta),0) s FROM xp_events WHERE user_id=? AND ts>=?').bind(id, wk).first()).s;
    }
    out.push(card);
  }
  return json({ ok: true, friends: out });
}

async function profile(url, env, u) {
  const id = parseInt(url.searchParams.get('id'), 10);
  if (!Number.isInteger(id)) return err('طلب غير صالح');
  if (id !== u.id && (!(await areFriends(env, u.id, id)) || await blockedEither(env, u.id, id))) return err('غير مسموح', 403);
  const f = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
  if (!f) return err('غير موجود', 404);
  const canSee = id === u.id || !!f.show_progress;
  const card = publicCard(f, await statsOf(env, id), canSee);
  if (canSee) {
    card.last_achievement = await lastAchievement(env, id);
    // لا نعرض إلا أرقام الدروس المكتملة ونسبها، لا إجابات ولا محتوى أسئلة
    card.lessons = (await env.DB.prepare('SELECT world,best_pct,completed FROM lesson_progress WHERE user_id=? AND grade=? ORDER BY world').bind(id, f.grade).all()).results;
    card.units = (await env.DB.prepare('SELECT unit FROM unit_progress WHERE user_id=? AND grade=? ORDER BY unit').bind(id, f.grade).all()).results.map(x => x.unit);
  }
  return json({ ok: true, profile: card });
}

// الترتيب بين الأصدقاء (نفس الصف فقط حتى تكون المقارنة عادلة)
async function leaderboard(url, env, u) {
  const type = url.searchParams.get('type') || 'genius';
  const period = ['day', 'week', 'all'].includes(url.searchParams.get('period')) ? url.searchParams.get('period') : 'all';
  if (!['genius', 'top', 'rising'].includes(type)) return err('تصنيف غير صالح');
  const ids = [u.id, ...(await friendIds(env, u.id))], rows = [];
  const start = periodStart(type === 'rising' ? 'week' : period);
  for (const id of ids) {
    const x = await env.DB.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
    if (!x || x.grade !== u.grade) continue;
    if (id !== u.id && (!x.show_progress || await blockedEither(env, u.id, id))) continue;
    let score;
    if (type === 'genius' || type === 'rising') {
      score = (await env.DB.prepare('SELECT COALESCE(SUM(delta),0) s FROM xp_events WHERE user_id=? AND ts>=?').bind(id, start).first()).s;
    } else {
      let l, n;
      if (period === 'all') {
        l = (await env.DB.prepare('SELECT COUNT(*) c FROM lesson_progress WHERE user_id=? AND grade=? AND completed=1').bind(id, x.grade).first()).c;
        n = (await env.DB.prepare('SELECT COUNT(*) c FROM unit_progress WHERE user_id=? AND grade=?').bind(id, x.grade).first()).c;
      } else {
        l = (await env.DB.prepare("SELECT COUNT(*) c FROM xp_events WHERE user_id=? AND reason='lesson_done' AND ts>=?").bind(id, start).first()).c;
        n = (await env.DB.prepare("SELECT COUNT(*) c FROM xp_events WHERE user_id=? AND reason='unit' AND ts>=?").bind(id, start).first()).c;
      }
      score = l + n;
    }
    rows.push({ id, nickname: x.nickname, avatar: x.avatar, score, me: id === u.id });
  }
  rows.sort((a, b) => b.score - a.score || a.nickname.localeCompare(b.nickname, 'ar'));
  let rank = 0, prev = null;
  rows.forEach((r, i) => { if (r.score !== prev) { rank = i + 1; prev = r.score; } r.rank = rank; });
  const mine = rows.find(r => r.me);
  const hints = [];
  if (mine) {
    const unit = type === 'top' ? 'درس أو وحدة' : 'نقطة';
    if (mine.rank === 1 && rows.length > 1) hints.push('أنت في المركز الأول بين أصدقائك! 🏆');
    else if (mine.rank > 1) {
      const above = rows.filter(r => r.rank < mine.rank).pop();
      const first = rows[0];
      hints.push(`أنت في المركز ${mine.rank} بين أصدقائك!`);
      if (above) hints.push(`بقي لك ${above.score - mine.score + 1} ${unit} لتتخطى ${above.nickname}.`);
      if (first && first.id !== (above && above.id)) hints.push(`تستطيع التفوق على صاحب المركز الأول!`);
    }
    if (rows.length === 1) hints.push('أضف أصدقاء لتبدأ المنافسة!');
  }
  return json({ ok: true, type, period: type === 'rising' ? 'week' : period, rows, hints });
}

// ---------------- الإشعارات والحائط ----------------
const REACTIONS = ['great', 'well', 'hero', 'go', 'deserve'];
async function notify(env, uid, kind, data = {}) {
  // حد أقصى لمنع الإغراق: 200 إشعارًا غير مقروء
  const c = (await env.DB.prepare('SELECT COUNT(*) c FROM notifications WHERE user_id=? AND is_read=0').bind(uid).first()).c;
  if (c >= 200) return;
  await env.DB.prepare('INSERT INTO notifications(user_id,kind,data,ts) VALUES(?,?,?,?)').bind(uid, kind, JSON.stringify(data), now()).run();
}
async function addFeed(env, userId, groupId, kind, data) {
  await env.DB.prepare('INSERT INTO feed(user_id,group_id,kind,data,ts) VALUES(?,?,?,?,?)').bind(userId, groupId, kind, JSON.stringify(data || {}), now()).run();
}
// يُستدعى فقط بعد منح XP فعلي على الخادم
async function afterProgress(env, u, events, levelBefore, levelAfter) {
  const fr = await friendIds(env, u.id);
  for (const [, why] of events) {
    if (why === 'lesson_done') await addFeed(env, u.id, null, 'lesson_done', {});
    if (why === 'unit') {
      await addFeed(env, u.id, null, 'unit', {});
      for (const f of fr) await notify(env, f, 'friend_achievement', { user: u.id, nickname: u.nickname, what: 'unit' });
    }
  }
  if (levelAfter > levelBefore) {
    await addFeed(env, u.id, null, 'level_up', { level: levelAfter });
    for (const f of fr) await notify(env, f, 'friend_achievement', { user: u.id, nickname: u.nickname, what: 'level', level: levelAfter });
  }
  const gs = await env.DB.prepare('SELECT group_id FROM group_members WHERE user_id=?').bind(u.id).all();
  for (const g of gs.results) await checkGroupGoal(env, g.group_id);
}
async function groupWeekXp(env, gid, start) {
  return (await env.DB.prepare('SELECT COALESCE(SUM(e.delta),0) s FROM xp_events e JOIN group_members m ON m.user_id=e.user_id AND m.group_id=? WHERE e.ts>=? AND e.ts>=m.joined_at').bind(gid, start).first()).s;
}
async function checkGroupGoal(env, gid) {
  const g = await env.DB.prepare('SELECT * FROM groups WHERE id=?').bind(gid).first(); if (!g) return;
  const start = periodStart('week'), xp = await groupWeekXp(env, gid, start);
  const mem = (await env.DB.prepare('SELECT user_id FROM group_members WHERE group_id=?').bind(gid).all()).results;
  const mark = async kind => (await env.DB.prepare('INSERT OR IGNORE INTO group_goal_awards(group_id,week_start,kind,ts) VALUES(?,?,?,?)').bind(gid, start, kind, now()).run()).meta.changes > 0;
  if (xp >= g.weekly_goal) {
    if (await mark('done')) {
      await addFeed(env, null, gid, 'group_goal', { name: g.name, goal: g.weekly_goal });
      for (const m of mem) await notify(env, m.user_id, 'group_goal_done', { group: gid, name: g.name });
    }
  } else if (xp >= g.weekly_goal * 0.8) {
    if (await mark('near')) for (const m of mem) await notify(env, m.user_id, 'group_goal_near', { group: gid, name: g.name });
  }
}

async function feedList(env, u) {
  const ids = [u.id, ...(await friendIds(env, u.id))];
  const groups = (await env.DB.prepare('SELECT group_id FROM group_members WHERE user_id=?').bind(u.id).all()).results.map(x => x.group_id);
  const ph = a => a.map(() => '?').join(',') || 'NULL';
  const rows = (await env.DB.prepare(`SELECT f.* FROM feed f WHERE (f.user_id IN (${ph(ids)}) AND f.group_id IS NULL) OR f.group_id IN (${ph(groups)}) ORDER BY f.ts DESC, f.id DESC LIMIT 40`).bind(...ids, ...groups).all()).results;
  return json({ ok: true, items: await decorateFeed(env, u, rows) });
}
async function decorateFeed(env, u, rows) {
  const out = [];
  for (const f of rows) {
    let who = null;
    if (f.user_id) {
      const x = await env.DB.prepare('SELECT id,nickname,avatar,show_progress FROM users WHERE id=?').bind(f.user_id).first();
      if (!x) continue;
      if (x.id !== u.id && (!x.show_progress || await blockedEither(env, u.id, x.id))) continue;
      who = { id: x.id, nickname: x.nickname, avatar: x.avatar };
    }
    const cnt = (await env.DB.prepare('SELECT type,COUNT(*) c FROM reactions WHERE feed_id=? GROUP BY type').bind(f.id).all()).results;
    const mine = await env.DB.prepare('SELECT type FROM reactions WHERE feed_id=? AND user_id=?').bind(f.id, u.id).first();
    out.push({ id: f.id, kind: f.kind, data: JSON.parse(f.data), ts: f.ts, group_id: f.group_id, user: who, reactions: Object.fromEntries(cnt.map(r => [r.type, r.c])), my_reaction: mine ? mine.type : null });
  }
  return out;
}
async function react(req, env, u) {
  const b = await req.json().catch(() => ({}));
  if (!REACTIONS.includes(b.type) || !Number.isInteger(b.id)) return err('طلب غير صالح');
  const f = await env.DB.prepare('SELECT * FROM feed WHERE id=?').bind(b.id).first();
  if (!f) return err('غير موجود', 404);
  let allowed = f.user_id === u.id || (f.user_id && await areFriends(env, u.id, f.user_id));
  if (!allowed && f.group_id) allowed = !!(await env.DB.prepare('SELECT 1 FROM group_members WHERE group_id=? AND user_id=?').bind(f.group_id, u.id).first());
  if (!allowed || (f.user_id && await blockedEither(env, u.id, f.user_id))) return err('غير مسموح', 403);
  const cur = await env.DB.prepare('SELECT type FROM reactions WHERE feed_id=? AND user_id=?').bind(b.id, u.id).first();
  if (cur && cur.type === b.type) await env.DB.prepare('DELETE FROM reactions WHERE feed_id=? AND user_id=?').bind(b.id, u.id).run();   // نفس التفاعل مرة ثانية = إلغاء
  else await env.DB.prepare('INSERT OR REPLACE INTO reactions(feed_id,user_id,type,ts) VALUES(?,?,?,?)').bind(b.id, u.id, b.type, now()).run();
  return json({ ok: true });
}
async function notifications(env, u) {
  const r = (await env.DB.prepare('SELECT id,kind,data,is_read,ts FROM notifications WHERE user_id=? ORDER BY ts DESC,id DESC LIMIT 50').bind(u.id).all()).results.map(n => ({ ...n, data: JSON.parse(n.data), is_read: !!n.is_read }));
  const unread = (await env.DB.prepare('SELECT COUNT(*) c FROM notifications WHERE user_id=? AND is_read=0').bind(u.id).first()).c;
  return json({ ok: true, unread, items: r });
}
async function notifRead(req, env, u) {
  const b = await req.json().catch(() => ({}));
  if (Number.isInteger(b.id)) await env.DB.prepare('UPDATE notifications SET is_read=1 WHERE id=? AND user_id=?').bind(b.id, u.id).run();
  else await env.DB.prepare('UPDATE notifications SET is_read=1 WHERE user_id=?').bind(u.id).run();
  return json({ ok: true });
}

// ---------------- المجموعات ----------------
const COVERS = ['violet', 'gold', 'blue', 'green', 'pink', 'orange'];
const MAX_GROUPS = 10, MAX_MEMBERS = 50;
const memberOf = (env, gid, uid) => env.DB.prepare('SELECT role FROM group_members WHERE group_id=? AND user_id=?').bind(gid, uid).first();
async function newGroupCode(env) {
  for (let i = 0; i < 8; i++) { const c = 'G' + randCode().slice(0, 6); if (!(await env.DB.prepare('SELECT 1 FROM groups WHERE invite_code=?').bind(c).first())) return c; }
  return 'G' + randHex(4).toUpperCase();
}
function cleanText(s, max) { return String(s || '').replace(/\s+/g, ' ').trim().slice(0, max); }

async function groupCreate(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const name = cleanText(b.name, 30);
  if (name.length < 3) return err('اسم المجموعة من 3 أحرف على الأقل');
  if (/[0-9\u0660-\u0669]{7,}/.test(name + (b.description || ''))) return err('لا تضع أرقام هواتف');
  const cnt = (await env.DB.prepare('SELECT COUNT(*) c FROM group_members WHERE user_id=?').bind(u.id).first()).c;
  if (cnt >= MAX_GROUPS) return err('وصلت للحد الأقصى من المجموعات');
  if (!(await rate(env, u.id, 'group_create'))) return err('وصلت للحد اليومي لإنشاء المجموعات', 429);
  const code = await newGroupCode(env);
  const r = await env.DB.prepare('INSERT INTO groups(name,description,cover,is_public,invite_code,owner_id,weekly_goal,created_at) VALUES(?,?,?,?,?,?,?,?)').bind(name, cleanText(b.description, 140), COVERS.includes(b.cover) ? b.cover : 'violet', b.is_public ? 1 : 0, code, u.id, 2000, now()).run();
  const gid = r.meta.last_row_id;
  await env.DB.prepare("INSERT INTO group_members(group_id,user_id,role,joined_at) VALUES(?,?,'owner',?)").bind(gid, u.id, now()).run();
  return json({ ok: true, id: gid, invite_code: code });
}
async function groupJoin(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const g = await env.DB.prepare('SELECT * FROM groups WHERE invite_code=?').bind(String(b.code || '').trim().toUpperCase()).first();
  if (!g) return err('كود المجموعة غير صحيح', 404);
  return joinGroup(env, u, g);
}
async function joinGroup(env, u, g) {
  if (await memberOf(env, g.id, u.id)) return err('أنت عضو بالفعل', 409);
  if ((await env.DB.prepare('SELECT COUNT(*) c FROM group_members WHERE user_id=?').bind(u.id).first()).c >= MAX_GROUPS) return err('وصلت للحد الأقصى من المجموعات');
  if ((await env.DB.prepare('SELECT COUNT(*) c FROM group_members WHERE group_id=?').bind(g.id).first()).c >= MAX_MEMBERS) return err('المجموعة مكتملة العدد');
  if (await blockedEither(env, u.id, g.owner_id)) return err('غير متاح', 403);
  await env.DB.prepare("INSERT INTO group_members(group_id,user_id,role,joined_at) VALUES(?,?,'member',?)").bind(g.id, u.id, now()).run();
  await env.DB.prepare("UPDATE group_invites SET status='accepted' WHERE group_id=? AND to_id=?").bind(g.id, u.id).run();
  const mods = (await env.DB.prepare("SELECT user_id FROM group_members WHERE group_id=? AND role IN ('owner','mod') AND user_id<>?").bind(g.id, u.id).all()).results;
  for (const m of mods) await notify(env, m.user_id, 'group_joined', { group: g.id, name: g.name, nickname: u.nickname });
  return json({ ok: true, id: g.id });
}
async function groupMine(env, u) {
  const rows = (await env.DB.prepare('SELECT g.id,g.name,g.cover,g.is_public,g.weekly_goal,m.role,(SELECT COUNT(*) FROM group_members WHERE group_id=g.id) members FROM groups g JOIN group_members m ON m.group_id=g.id WHERE m.user_id=? ORDER BY m.joined_at').bind(u.id).all()).results;
  const start = periodStart('week');
  for (const g of rows) { g.week_xp = await groupWeekXp(env, g.id, start); g.pct = Math.min(100, Math.round(g.week_xp / g.weekly_goal * 100)); }
  return json({ ok: true, groups: rows });
}
async function groupGet(url, env, u) {
  const gid = parseInt(url.searchParams.get('id'), 10);
  const me = await memberOf(env, gid, u.id);
  if (!me) return err('غير مسموح', 403);
  const g = await env.DB.prepare('SELECT * FROM groups WHERE id=?').bind(gid).first();
  const start = periodStart('week'), end = start + 7 * 86400000;
  const ms = (await env.DB.prepare('SELECT m.user_id,m.role,x.nickname,x.avatar,x.show_progress,x.grade FROM group_members m JOIN users x ON x.id=m.user_id WHERE m.group_id=?').bind(gid).all()).results;
  const members = [];
  for (const m of ms) {
    if (m.user_id !== u.id && await blockedEither(env, u.id, m.user_id)) continue;
    const vis = m.user_id === u.id || m.show_progress;
    const s = await statsOf(env, m.user_id);
    const wk = (await env.DB.prepare('SELECT COALESCE(SUM(delta),0) s FROM xp_events WHERE user_id=? AND ts>=?').bind(m.user_id, Math.max(start, 0)).first()).s;
    members.push({ id: m.user_id, nickname: m.nickname, avatar: m.avatar, role: m.role, me: m.user_id === u.id, ...(vis ? { level: levelOf(s.xp), xp: s.xp, week_xp: wk } : { hidden: true, week_xp: 0 }) });
  }
  members.sort((a, b) => (b.xp || 0) - (a.xp || 0));
  members.forEach((m, i) => { m.rank = i + 1; });
  const weekXp = await groupWeekXp(env, gid, start);
  const feedRows = (await env.DB.prepare('SELECT * FROM feed WHERE group_id=? OR (user_id IN (SELECT user_id FROM group_members WHERE group_id=?) AND group_id IS NULL) ORDER BY ts DESC,id DESC LIMIT 20').bind(gid, gid).all()).results;
  const goalDone = !!(await env.DB.prepare("SELECT 1 FROM group_goal_awards WHERE group_id=? AND week_start=? AND kind='done'").bind(gid, start).first());
  const achievements = (await env.DB.prepare("SELECT week_start,ts FROM group_goal_awards WHERE group_id=? AND kind='done' ORDER BY ts DESC LIMIT 10").bind(gid).all()).results;
  return json({
    ok: true,
    group: { id: g.id, name: g.name, description: g.description, cover: g.cover, is_public: !!g.is_public, role: me.role, member_count: members.length, total_xp: members.reduce((a, m) => a + (m.xp || 0), 0), invite_code: me.role === 'member' && !g.is_public ? null : g.invite_code, weekly_goal: g.weekly_goal },
    goal: { target: g.weekly_goal, week_xp: weekXp, pct: Math.min(100, Math.round(weekXp / g.weekly_goal * 100)), remaining_ms: Math.max(0, end - now()), status: goalDone ? 'achieved' : weekXp >= g.weekly_goal * 0.8 ? 'near' : 'in_progress' },
    members, feed: await decorateFeed(env, u, feedRows), achievements,
  });
}
async function groupEdit(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const me = await memberOf(env, b.id, u.id);
  if (!me || me.role !== 'owner') return err('للقائد فقط', 403);
  const sets = [], vals = [];
  if (b.name !== undefined) { const n = cleanText(b.name, 30); if (n.length < 3) return err('اسم قصير'); sets.push('name=?'); vals.push(n); }
  if (b.description !== undefined) { sets.push('description=?'); vals.push(cleanText(b.description, 140)); }
  if (b.cover !== undefined && COVERS.includes(b.cover)) { sets.push('cover=?'); vals.push(b.cover); }
  if (b.is_public !== undefined) { sets.push('is_public=?'); vals.push(b.is_public ? 1 : 0); }
  if (b.weekly_goal !== undefined) { const w = Number(b.weekly_goal); if (!Number.isInteger(w) || w < 500 || w > 50000) return err('الهدف بين 500 و50000'); sets.push('weekly_goal=?'); vals.push(w); }
  if (b.new_code) { sets.push('invite_code=?'); vals.push(await newGroupCode(env)); }
  if (!sets.length) return err('لا تغيير');
  await env.DB.prepare(`UPDATE groups SET ${sets.join(',')} WHERE id=?`).bind(...vals, b.id).run();
  return json({ ok: true });
}
async function groupRole(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const me = await memberOf(env, b.id, u.id);
  if (!me || me.role !== 'owner') return err('للقائد فقط', 403);
  if (!['mod', 'member'].includes(b.role) || b.user === u.id) return err('طلب غير صالح');
  const r = await env.DB.prepare("UPDATE group_members SET role=? WHERE group_id=? AND user_id=? AND role<>'owner'").bind(b.role, b.id, b.user).run();
  return r.meta.changes ? json({ ok: true }) : err('العضو غير موجود', 404);
}
async function groupKick(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const me = await memberOf(env, b.id, u.id), t = await memberOf(env, b.id, b.user);
  if (!me || me.role === 'member') return err('للقائد والمشرفين فقط', 403);
  if (!t || b.user === u.id) return err('طلب غير صالح');
  if (t.role === 'owner' || (t.role === 'mod' && me.role !== 'owner')) return err('لا تملك صلاحية إزالة هذا العضو', 403);
  await env.DB.prepare('DELETE FROM group_members WHERE group_id=? AND user_id=?').bind(b.id, b.user).run();
  return json({ ok: true });
}
async function groupLeave(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const me = await memberOf(env, b.id, u.id);
  if (!me) return err('لست عضوًا', 404);
  await env.DB.prepare('DELETE FROM group_members WHERE group_id=? AND user_id=?').bind(b.id, u.id).run();
  if (me.role === 'owner') {
    const next = await env.DB.prepare("SELECT user_id FROM group_members WHERE group_id=? ORDER BY CASE role WHEN 'mod' THEN 0 ELSE 1 END, joined_at LIMIT 1").bind(b.id).first();
    if (next) { await env.DB.prepare("UPDATE group_members SET role='owner' WHERE group_id=? AND user_id=?").bind(b.id, next.user_id).run(); await env.DB.prepare('UPDATE groups SET owner_id=? WHERE id=?').bind(next.user_id, b.id).run(); }
    else await purgeGroup(env, b.id);
  }
  return json({ ok: true });
}
async function purgeGroup(env, gid) {
  for (const q of ['DELETE FROM group_members WHERE group_id=?', 'DELETE FROM group_invites WHERE group_id=?', 'DELETE FROM group_goal_awards WHERE group_id=?', 'DELETE FROM reactions WHERE feed_id IN (SELECT id FROM feed WHERE group_id=?)', 'DELETE FROM feed WHERE group_id=?', 'DELETE FROM groups WHERE id=?']) await env.DB.prepare(q).bind(gid).run();
}
async function groupDelete(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const me = await memberOf(env, b.id, u.id);
  if (!me || me.role !== 'owner') return err('للقائد فقط', 403);
  await purgeGroup(env, b.id);
  return json({ ok: true });
}
async function groupInvite(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const me = await memberOf(env, b.id, u.id);
  if (!me) return err('غير مسموح', 403);
  if (!Number.isInteger(b.friend) || !(await areFriends(env, u.id, b.friend))) return err('يمكنك دعوة أصدقائك فقط', 403);
  if (await memberOf(env, b.id, b.friend)) return err('عضو بالفعل', 409);
  if (!(await rate(env, u.id, 'invite'))) return err('وصلت للحد اليومي للدعوات', 429);
  const g = await env.DB.prepare('SELECT name FROM groups WHERE id=?').bind(b.id).first();
  await env.DB.prepare("INSERT INTO group_invites(group_id,from_id,to_id,created_at) VALUES(?,?,?,?) ON CONFLICT(group_id,to_id) DO UPDATE SET status='pending',from_id=excluded.from_id,created_at=excluded.created_at WHERE status<>'pending'").bind(b.id, u.id, b.friend, now()).run();
  await notify(env, b.friend, 'group_invite', { group: b.id, name: g.name, nickname: u.nickname });
  return json({ ok: true });
}
async function groupInvites(env, u) {
  const r = (await env.DB.prepare("SELECT i.id,i.group_id,g.name,g.cover,x.nickname from_nick FROM group_invites i JOIN groups g ON g.id=i.group_id JOIN users x ON x.id=i.from_id WHERE i.to_id=? AND i.status='pending' ORDER BY i.created_at DESC").bind(u.id).all()).results;
  return json({ ok: true, invites: r });
}
async function groupInviteRespond(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const i = await env.DB.prepare("SELECT * FROM group_invites WHERE id=? AND to_id=? AND status='pending'").bind(b.id, u.id).first();
  if (!i) return err('الدعوة غير موجودة', 404);
  if (!b.accept) { await env.DB.prepare("UPDATE group_invites SET status='declined' WHERE id=?").bind(i.id).run(); return json({ ok: true }); }
  const g = await env.DB.prepare('SELECT * FROM groups WHERE id=?').bind(i.group_id).first();
  return g ? joinGroup(env, u, g) : err('المجموعة محذوفة', 404);
}
async function groupPublic(env, u) {
  const r = (await env.DB.prepare('SELECT g.id,g.name,g.description,g.cover,(SELECT COUNT(*) FROM group_members WHERE group_id=g.id) members FROM groups g WHERE g.is_public=1 AND g.id NOT IN (SELECT group_id FROM group_members WHERE user_id=?) ORDER BY members DESC LIMIT 20').bind(u.id).all()).results;
  return json({ ok: true, groups: r });
}
async function groupJoinPublic(req, env, u) {
  const b = await req.json().catch(() => ({}));
  const g = await env.DB.prepare('SELECT * FROM groups WHERE id=? AND is_public=1').bind(b.id).first();
  return g ? joinGroup(env, u, g) : err('المجموعة غير متاحة', 404);
}

// استيراد تقدم الجهاز المحلي مرة واحدة لكل صف (ينضم للترتيب الإجمالي فقط، لا اليومي ولا الأسبوعي)
async function importProgress(req, env, u) {
  const b = await req.json().catch(() => ({}));
  if (!GRADES.includes(b.grade)) return err('صف غير صالح');
  const st = await env.DB.prepare('SELECT last_award FROM user_stats WHERE user_id=?').bind(u.id).first();
  const flags = (st && st.last_award) || '';
  if (flags.split(',').includes('imp:' + b.grade)) return json({ ok: true, imported: 0, already: true, me: await meObj(env, u) });
  if (!(await rate(env, u.id, 'progress'))) return err('طلبات كثيرة', 429);
  const t = now(); let xp = 0, lessons = 0, units = 0;
  const worlds = b.worlds && typeof b.worlds === 'object' ? Object.entries(b.worlds).slice(0, 200) : [];
  for (const [k, v] of worlds) {
    const w = Number(k), p = Math.round(Number(v) * 1000) / 1000;
    if (!Number.isInteger(w) || w < 0 || w > MAX_WORLD || !(p > 0 && p <= 1)) continue;
    const r = await env.DB.prepare('INSERT OR IGNORE INTO lesson_progress(user_id,grade,world,best_pct,completed,updated_at) VALUES(?,?,?,?,?,?)').bind(u.id, b.grade, w, p, p >= PASS ? 1 : 0, t).run();
    if (!r.meta.changes) continue;
    xp += Math.round(p * XP_LESSON_MAX); if (p >= PASS) { xp += XP_LESSON_DONE; lessons++; }
  }
  for (const un of (Array.isArray(b.units) ? b.units : []).slice(0, 50)) {
    if (!Number.isInteger(un) || un < 0 || un > MAX_UNIT) continue;
    if ((await env.DB.prepare('INSERT OR IGNORE INTO unit_progress(user_id,grade,unit,done_at) VALUES(?,?,?,?)').bind(u.id, b.grade, un, t).run()).meta.changes) { xp += XP_UNIT_DONE; units++; }
  }
  if (xp) await env.DB.prepare("INSERT INTO xp_events(user_id,grade,delta,reason,ts) VALUES(?,?,?,'import',0)").bind(u.id, b.grade, xp).run();
  await env.DB.prepare('UPDATE user_stats SET xp=xp+?, lessons_done=lessons_done+?, units_done=units_done+?, last_award=? WHERE user_id=?').bind(xp, lessons, units, (flags ? flags + ',' : '') + 'imp:' + b.grade, u.id).run();
  return json({ ok: true, imported: xp, me: await meObj(env, u) });
}

async function blocksList(env, u) {
  const r = (await env.DB.prepare('SELECT x.id,x.nickname,x.avatar FROM blocks b JOIN users x ON x.id=b.blocked_id WHERE b.blocker_id=? ORDER BY b.created_at DESC').bind(u.id).all()).results;
  return json({ ok: true, blocked: r });
}
export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const url = new URL(req.url), p = url.pathname;
    try {
      if (p === '/c/join' && req.method === 'POST') return await join(req, env);
      if (!p.startsWith('/c/')) return err('غير موجود', 404);
      const u = await auth(req, env);
      if (!u) return err('غير مصرح', 401);
      switch (p) {
        case '/c/me': return json({ ok: true, me: await meObj(env, u) });
        case '/c/settings': return await settings(req, env, u);
        case '/c/progress': return await progress(req, env, u);
        case '/c/progress/import': return await importProgress(req, env, u);
        case '/c/search': return await search(url, env, u);
        case '/c/friends': return await friendsList(env, u);
        case '/c/friends/request': return await sendRequest(req, env, u);
        case '/c/friends/respond': return await respond(req, env, u);
        case '/c/friends/cancel': return await cancel(req, env, u);
        case '/c/friends/remove': return await removeFriend(req, env, u);
        case '/c/requests': return await requests(env, u);
        case '/c/block': return await block(req, env, u, true);
        case '/c/blocks': return await blocksList(env, u);
        case '/c/unblock': return await block(req, env, u, false);
        case '/c/report': return await report(req, env, u);
        case '/c/profile': return await profile(url, env, u);
        case '/c/leaderboard': return await leaderboard(url, env, u);
        case '/c/feed': return await feedList(env, u);
        case '/c/react': return await react(req, env, u);
        case '/c/notifications': return await notifications(env, u);
        case '/c/notifications/read': return await notifRead(req, env, u);
        case '/c/groups/create': return await groupCreate(req, env, u);
        case '/c/groups/join': return await groupJoin(req, env, u);
        case '/c/groups/mine': return await groupMine(env, u);
        case '/c/groups/get': return await groupGet(url, env, u);
        case '/c/groups/edit': return await groupEdit(req, env, u);
        case '/c/groups/role': return await groupRole(req, env, u);
        case '/c/groups/kick': return await groupKick(req, env, u);
        case '/c/groups/leave': return await groupLeave(req, env, u);
        case '/c/groups/delete': return await groupDelete(req, env, u);
        case '/c/groups/invite': return await groupInvite(req, env, u);
        case '/c/groups/invites': return await groupInvites(env, u);
        case '/c/groups/invite/respond': return await groupInviteRespond(req, env, u);
        case '/c/groups/public': return await groupPublic(env, u);
        case '/c/groups/join-public': return await groupJoinPublic(req, env, u);
      }
      return err('غير موجود', 404);
    } catch (e) { return err('خطأ في الخادم', 500); }
  },
};
