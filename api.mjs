/* دالة Netlify واحدة: تحمي /lab و /admin وتخدم /api/* — التخزين في Netlify Blobs */
import { getStore } from '@netlify/blobs';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const config = { path: ['/api/*', '/lab', '/admin'] };

const SESSION_S = 8 * 3600;
const env = k => (globalThis.Netlify?.env?.get(k)) ?? process.env[k];
const users = () => getStore({ name: 'users', consistency: 'strong' });
const fails = () => getStore({ name: 'fails', consistency: 'strong' });
const key = e => encodeURIComponent(e);

/* ---------- كلمات المرور ---------- */
function hash(pw, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  return { salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') };
}
function checkPw(u, pw) {
  const a = Buffer.from(hash(pw, u.salt).hash, 'hex'), b = Buffer.from(u.hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const validEmail = e => typeof e === 'string' && e.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const validPw = p => typeof p === 'string' && p.length >= 6 && p.length <= 100;

/* ---------- مفتاح توقيع الجلسات: من JWT_SECRET إن وُجد، وإلا يُولَّد ويُحفظ تلقائياً ---------- */
let SECRET;
async function getSecret() {
  if (SECRET) return SECRET;
  const e = env('JWT_SECRET');
  if (e && e.length >= 16) return (SECRET = e);
  const s = getStore({ name: 'config', consistency: 'strong' });
  let v = await s.get('secret');
  if (!v) { v = crypto.randomBytes(32).toString('hex'); await s.set('secret', v); }
  return (SECRET = v);
}
const sign = async d => crypto.createHmac('sha256', await getSecret()).update(d).digest('base64url');
async function makeToken(u) {
  const body = Buffer.from(JSON.stringify({ e: u.email, v: u.hash.slice(0, 12), x: Date.now() + SESSION_S * 1000 })).toString('base64url');
  return body + '.' + await sign(body);
}
async function currentUser(req) {
  const m = /(?:^|;\s*)sid=([\w-]+\.[\w-]+)/.exec(req.headers.get('cookie') || '');
  if (!m) return null;
  const [body, sig] = m[1].split('.');
  const good = Buffer.from(await sign(body)), got = Buffer.from(sig);
  if (good.length !== got.length || !crypto.timingSafeEqual(good, got)) return null;
  let p; try { p = JSON.parse(Buffer.from(body, 'base64url').toString()); } catch { return null; }
  if (!p.x || p.x < Date.now()) return null;
  const u = await users().get(key(p.e), { type: 'json' });
  // يبطل التوكن إذا عُطّل الحساب أو تغيّرت كلمة المرور
  return u && u.status === 'active' && u.hash.slice(0, 12) === p.v ? u : null;
}

/* ---------- تحديد المحاولات ---------- */
const fkey = s => crypto.createHash('sha256').update(s).digest('hex');
async function isBlocked(k) { const f = await fails().get(fkey(k), { type: 'json' }); return !!(f && f.n >= 5 && f.until > Date.now()); }
async function addFail(k) {
  const id = fkey(k), f = (await fails().get(id, { type: 'json' })) || { n: 0, until: 0 };
  if (f.until && f.until < Date.now()) { f.n = 0; f.until = 0; }
  f.n++; if (f.n >= 5) f.until = Date.now() + 10 * 60 * 1000;
  await fails().setJSON(id, f);
}
const clearFails = k => fails().delete(fkey(k));

/* ---------- أدوات ---------- */
const HDR = { 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store' };
const json = (o, code = 200, extra = {}) => new Response(JSON.stringify(o), { status: code, headers: { 'Content-Type': 'application/json; charset=utf-8', ...HDR, ...extra } });
const redirect = to => new Response(null, { status: 302, headers: { Location: to, ...HDR } });
const cookie = (v, age) => `sid=${v}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${age}`;
const pub = u => ({ email: u.email, role: u.role, status: u.status, created: u.created });

/* الصفحات المحمية تُنسخ وقت البناء إلى مجلد protected (انظر netlify.toml) */
function page(name) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const cands = [path.join(here, '../../protected', name), path.join(env('LAMBDA_TASK_ROOT') || '', 'protected', name), path.join(process.cwd(), 'protected', name)];
  for (const c of cands) { try { return new Response(fs.readFileSync(c), { headers: { 'Content-Type': 'text/html; charset=utf-8', ...HDR } }); } catch {} }
  return json({ error: 'ملف الصفحة غير موجود (راجع سجل البناء Deploy log)' }, 500);
}
async function allUsers() {
  const s = users(), { blobs } = await s.list();
  return (await Promise.all(blobs.map(b => s.get(b.key, { type: 'json' })))).filter(Boolean);
}
const activeAdmins = list => list.filter(u => u.role === 'admin' && u.status === 'active').length;
const hasUsers = async () => (await users().list()).blobs.length > 0;
const envAdmin = () => validEmail((env('ADMIN_EMAIL') || '').trim().toLowerCase()) && validPw(env('ADMIN_PASSWORD'));

/* اختياري: إنشاء المدير الأول من متغيرات البيئة ADMIN_EMAIL و ADMIN_PASSWORD */
async function bootstrap() {
  if (!envAdmin() || await hasUsers()) return;
  const e = env('ADMIN_EMAIL').trim().toLowerCase();
  await users().setJSON(key(e), { email: e, ...hash(env('ADMIN_PASSWORD')), role: 'admin', status: 'active', created: Date.now() });
}

/* ---------- المعالج ---------- */
export default async (req, context) => {
  try {
    const url = new URL(req.url), p = url.pathname.replace(/\/$/, '') || '/';
    const ip = context?.ip || req.headers.get('x-nf-client-connection-ip') || 'ip';
    const me = await currentUser(req);

    if (req.method === 'GET') {
      if (p === '/lab') return me ? page('lab.html') : redirect('/');
      if (p === '/admin') return me && me.role === 'admin' ? page('admin.html') : redirect('/');
      if (p === '/api/me') return json(me ? pub(me) : {});
      if (p === '/api/status') return json({ setup: !envAdmin() && !(await hasUsers()) });
      return json({ error: 'غير موجود' }, 404);
    }
    if (req.method !== 'POST' || !(req.headers.get('content-type') || '').includes('application/json')) return json({ error: 'طلب غير صالح' }, 400);
    let b = {}; try { b = await req.json(); } catch {}

    /* الإعداد الأولي: يعمل مرة واحدة فقط وقبل وجود أي مستخدم */
    if (p === '/api/setup') {
      if (envAdmin() || await hasUsers()) return json({ error: 'تم الإعداد مسبقاً' }, 403);
      const email = String(b.email || '').trim().toLowerCase();
      if (!validEmail(email)) return json({ error: 'البريد الإلكتروني غير صالح' }, 400);
      if (!validPw(b.password)) return json({ error: 'كلمة المرور 6 أحرف على الأقل' }, 400);
      const u = { email, ...hash(b.password), role: 'admin', status: 'active', created: Date.now() };
      await users().setJSON(key(email), u);
      return json({ ok: true, role: 'admin' }, 200, { 'Set-Cookie': cookie(await makeToken(u), SESSION_S) });
    }

    if (p === '/api/login') {
      await bootstrap();
      const email = String(b.email || '').trim().toLowerCase(), k = ip + '|' + email;
      if (await isBlocked(k)) return json({ error: 'محاولات كثيرة، حاول بعد 10 دقائق' }, 429);
      const u = await users().get(key(email), { type: 'json' });
      if (!u || !checkPw(u, String(b.password || ''))) { await addFail(k); return json({ error: 'البريد أو كلمة المرور غير صحيحة' }, 401); }
      if (u.status === 'pending') return json({ error: 'حسابك بانتظار موافقة المدير' }, 403);
      if (u.status !== 'active') return json({ error: 'هذا الحساب معطّل' }, 403);
      await clearFails(k);
      return json({ ok: true, role: u.role }, 200, { 'Set-Cookie': cookie(await makeToken(u), SESSION_S) });
    }
    if (p === '/api/logout') return json({ ok: true }, 200, { 'Set-Cookie': cookie('', 0) });

    if (p === '/api/signup') {
      const email = String(b.email || '').trim().toLowerCase(), k = 'su|' + ip;
      if (await isBlocked(k)) return json({ error: 'محاولات كثيرة، حاول لاحقاً' }, 429);
      await addFail(k);
      if (!validEmail(email)) return json({ error: 'البريد الإلكتروني غير صالح' }, 400);
      if (!validPw(b.password)) return json({ error: 'كلمة المرور 6 أحرف على الأقل' }, 400);
      if (await users().get(key(email))) return json({ error: 'هذا البريد مسجّل مسبقاً' }, 409);
      await users().setJSON(key(email), { email, ...hash(b.password), role: 'user', status: 'pending', created: Date.now() });
      return json({ ok: true });
    }

    /* ----- المدير فقط ----- */
    if (!me || me.role !== 'admin') return json({ error: 'غير مصرّح' }, 403);
    if (p === '/api/admin/users') return json((await allUsers()).sort((a, c) => a.created - c.created).map(pub));

    if (p === '/api/admin/add') {
      const email = String(b.email || '').trim().toLowerCase();
      if (!validEmail(email)) return json({ error: 'البريد الإلكتروني غير صالح' }, 400);
      if (!validPw(b.password)) return json({ error: 'كلمة المرور 6 أحرف على الأقل' }, 400);
      if (await users().get(key(email))) return json({ error: 'هذا البريد مسجّل مسبقاً' }, 409);
      await users().setJSON(key(email), { email, ...hash(b.password), role: b.role === 'admin' ? 'admin' : 'user', status: 'active', created: Date.now() });
      return json({ ok: true });
    }

    const email = String(b.email || '').trim().toLowerCase();
    const t = await users().get(key(email), { type: 'json' });
    if (!t) return json({ error: 'المستخدم غير موجود' }, 404);
    const save = () => users().setJSON(key(t.email), t);
    const list = await allUsers();

    if (p === '/api/admin/status') {
      if (!['active', 'disabled'].includes(b.status)) return json({ error: 'حالة غير صالحة' }, 400);
      if (t.role === 'admin' && t.status === 'active' && b.status !== 'active' && activeAdmins(list) <= 1) return json({ error: 'لا يمكن تعطيل آخر مدير' }, 400);
      t.status = b.status; await save(); return json({ ok: true });
    }
    if (p === '/api/admin/role') {
      if (!['admin', 'user'].includes(b.role)) return json({ error: 'صلاحية غير صالحة' }, 400);
      if (t.role === 'admin' && b.role !== 'admin' && activeAdmins(list) <= 1) return json({ error: 'لا يمكن إزالة آخر مدير' }, 400);
      t.role = b.role; await save(); return json({ ok: true });
    }
    if (p === '/api/admin/password') {
      if (!validPw(b.password)) return json({ error: 'كلمة المرور 6 أحرف على الأقل' }, 400);
      Object.assign(t, hash(b.password)); await save();
      // إن غيّر المدير كلمته هو، نجدّد جلسته حتى لا يُخرج
      return json({ ok: true }, 200, t.email === me.email ? { 'Set-Cookie': cookie(await makeToken(t), SESSION_S) } : {});
    }
    if (p === '/api/admin/delete') {
      if (t.email === me.email) return json({ error: 'لا يمكنك حذف حسابك' }, 400);
      if (t.role === 'admin' && t.status === 'active' && activeAdmins(list) <= 1) return json({ error: 'لا يمكن حذف آخر مدير' }, 400);
      await users().delete(key(t.email)); return json({ ok: true });
    }
    return json({ error: 'غير موجود' }, 404);
  } catch (e) {
    console.error(e);
    return json({ error: 'خطأ في الخادم' }, 500);
  }
};
