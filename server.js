const express = require('express');
const crypto = require('crypto');
const path = require('path');
const db = require('./db');

const PROD = process.env.NODE_ENV === 'production';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
if (!ADMIN_PASSWORD) { console.error('ADMIN_PASSWORD is required'); process.exit(1); }
const ADMIN_PATH = process.env.ADMIN_PATH || '/admin-4f9a2';
const ADMIN_HTML = path.join(__dirname, 'admin.html');
const SECRET = process.env.SESSION_SECRET ||
  crypto.createHash('sha256').update('sess|' + (process.env.DATABASE_URL || '') + '|' + ADMIN_PASSWORD).digest('hex');

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '6mb' }));
app.use((req, res, next) => {
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('X-Frame-Options', 'SAMEORIGIN');
  res.set('Referrer-Policy', 'same-origin');
  next();
});

// ---------- password + session ----------
const hashPw = (pw, salt) => crypto.scryptSync(String(pw), salt, 32).toString('hex');
async function passwordState() {
  const rows = await db.query("SELECT value FROM settings WHERE key = 'admin_password'");
  return rows.length ? rows[0].value : null; // "salt:hash" once changed from the env value
}
async function checkPassword(pw) {
  const stored = await passwordState();
  if (stored) { const [salt, h] = stored.split(':'); return safeEq(hashPw(pw, salt), h); }
  return safeEq(String(pw), ADMIN_PASSWORD);
}
function safeEq(a, b) {
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}
const sign = (data, ver) => crypto.createHmac('sha256', SECRET + ver).update(data).digest('hex');
async function makeToken() {
  const ver = (await passwordState()) || 'env';
  const exp = Date.now() + 14 * 24 * 3600 * 1000;
  const data = Buffer.from(JSON.stringify({ u: ADMIN_USER, exp })).toString('base64url');
  return data + '.' + sign(data, ver);
}
function parseCookies(req) {
  const o = {};
  (req.headers.cookie || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); });
  return o;
}
async function isAuthed(req) {
  const t = parseCookies(req).session;
  if (!t || !t.includes('.')) return false;
  const [data, sig] = t.split('.');
  const ver = (await passwordState()) || 'env';
  if (!safeEq(sig, sign(data, ver))) return false;
  try { return JSON.parse(Buffer.from(data, 'base64url').toString()).exp > Date.now(); } catch { return false; }
}
function cookieOpts(extra = {}) { return { httpOnly: true, secure: PROD, sameSite: 'strict', path: '/', ...extra }; }
function setCookie(res, name, value, o) {
  let s = `${name}=${encodeURIComponent(value)}; Path=${o.path}; SameSite=Strict`;
  if (o.httpOnly) s += '; HttpOnly';
  if (o.secure) s += '; Secure';
  if (o.maxAge !== undefined) s += `; Max-Age=${o.maxAge}`;
  res.append('Set-Cookie', s);
}
const wrap = fn => (req, res) => fn(req, res).catch(e => { console.error(e); res.status(500).json({ error: 'حدث خطأ في السيرفر' }); });
const requireAdmin = (req, res, next) => isAuthed(req).then(ok => ok ? next() : res.status(401).json({ error: 'غير مصرح' })).catch(() => res.status(500).json({ error: 'حدث خطأ' }));

const fails = new Map();
function limited(ip) {
  const r = fails.get(ip); if (!r) return false;
  if (Date.now() - r.t > 15 * 60 * 1000) { fails.delete(ip); return false; }
  return r.n >= 8;
}
function fail(ip) { const r = fails.get(ip); if (!r || Date.now() - r.t > 15 * 60 * 1000) fails.set(ip, { n: 1, t: Date.now() }); else r.n++; }

// ---------- product helpers ----------
const productOut = p => ({ id: p.id, name: p.name, description: p.description, categoryId: p.category_id, price: (p.price === null || p.price === undefined) ? null : Number(p.price), image: p.image_data ? ('/api/img/' + p.id) : (p.image_url || ''), imageUrl: p.image_url || '', hasUpload: !!p.image_data, sort: p.sort });
function cleanProduct(b, partial) {
  const out = {};
  if (!partial || b.name !== undefined) {
    const name = String(b.name || '').trim();
    if (!name || name.length > 120) throw new Error('اسم المنتج مطلوب');
    out.name = name;
  }
  if (!partial || b.price !== undefined) {
    const raw = b.price;
    if (raw === '' || raw === null || raw === undefined) {
      out.price = null; // سعر غير محدد: الموقع بيعرض "اسأل عن السعر"
    } else {
      const p = Number(raw);
      if (!(p > 0) || p > 1000000) throw new Error('السعر غير صحيح');
      out.price = Math.round(p * 100) / 100;
    }
  }
  if (!partial || b.categoryId !== undefined) {
    const c = Number(b.categoryId);
    if (!Number.isInteger(c) || c < 1) throw new Error('اختار القسم');
    out.category_id = c;
  }
  if (!partial || b.description !== undefined) out.description = String(b.description || '').slice(0, 200);
  if (!partial || b.imageUrl !== undefined) {
    const u = String(b.imageUrl || '').trim();
    if (u && !/^https?:\/\/[^\s"'<>]{4,500}$/.test(u)) throw new Error('لينك الصورة غير صحيح');
    out.image_url = u;
  }
  if (b.imageData !== undefined) {
    const img = String(b.imageData || '');
    if (img === '') out.image_data = '';
    else if (!/^data:image\/(png|jpe?g|webp);base64,/.test(img) || img.length > 2600000) throw new Error('الصورة كبيرة أو غير صالحة');
    else out.image_data = img;
  }
  return out;
}
const bad = (res, e) => res.status(400).json({ error: e.message });

// ---------- publish to GitHub Pages ----------
async function gh(pathname, opts = {}) {
  const token = process.env.GITHUB_TOKEN;
  const r = await fetch('https://api.github.com' + pathname, {
    ...opts,
    headers: {
      Authorization: 'Bearer ' + token,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'abou-shanab-admin',
      'Content-Type': 'application/json',
      ...(opts.headers || {})
    }
  });
  const text = await r.text();
  if (!r.ok) throw new Error('GitHub ' + r.status + ': ' + text.slice(0, 300));
  return text ? JSON.parse(text) : {};
}
async function publish() {
  const token = process.env.GITHUB_TOKEN;
  if (!token) return { ok: true, skipped: true };
  const owner = process.env.GITHUB_OWNER || 'gaber853';
  const repo = process.env.GITHUB_REPO || 'abou-shanab';
  const branch = process.env.GITHUB_BRANCH || 'main';
  const imgDir = process.env.GITHUB_IMG_DIR || 'img';
  const cats = await db.query('SELECT id, name FROM categories ORDER BY sort, id');
  const products = await db.query('SELECT * FROM products ORDER BY sort, id');
  const catName = new Map(cats.map(c => [c.id, c.name]));
  const stamp = Date.now();
  const items = products.map(p => ({
    id: p.id,
    name: p.name,
    cat: catName.get(p.category_id) || '',
    desc: p.description || '',
    price: (p.price === null || p.price === undefined) ? null : Number(p.price),
    img: p.image_data ? `${imgDir}/p-${p.id}.jpg?v=${stamp}` : (p.image_url || '')
  }));
  const data = { updated: new Date().toISOString(), categories: cats.map(c => c.name), products: items };

  const ref = await gh(`/repos/${owner}/${repo}/git/ref/heads/${branch}`);
  const head = ref.object.sha;
  const headCommit = await gh(`/repos/${owner}/${repo}/git/commits/${head}`);
  const entries = [{ path: 'products.json', mode: '100644', type: 'blob', content: JSON.stringify(data, null, 1) }];
  const wanted = new Set();
  for (const p of products) {
    if (!p.image_data) continue;
    const m = /^data:image\/(png|jpe?g|webp);base64,(.+)$/.exec(p.image_data);
    if (!m) continue;
    const file = `${imgDir}/p-${p.id}.jpg`;
    wanted.add(file);
    entries.push({ path: file, mode: '100644', type: 'blob', content: Buffer.from(m[2], 'base64').toString('base64'), encoding: 'base64' });
  }
  // remove image files no longer used
  try {
    const listing = await gh(`/repos/${owner}/${repo}/contents/${imgDir}?ref=${branch}`);
    if (Array.isArray(listing)) {
      for (const f of listing) if (f.type === 'file' && !wanted.has(f.path)) entries.push({ path: f.path, mode: '100644', type: 'blob', sha: null });
    }
  } catch (e) { /* no img dir yet */ }

  const tree = await gh(`/repos/${owner}/${repo}/git/trees`, { method: 'POST', body: JSON.stringify({ base_tree: headCommit.tree.sha, tree: entries }) });
  const commit = await gh(`/repos/${owner}/${repo}/git/commits`, { method: 'POST', body: JSON.stringify({ message: 'تحديث المنتجات من لوحة التحكم', tree: tree.sha, parents: [head] }) });
  await gh(`/repos/${owner}/${repo}/git/refs/heads/${branch}`, { method: 'PATCH', body: JSON.stringify({ sha: commit.sha, force: false }) });
  return { ok: true, commit: commit.sha.slice(0, 7), count: items.length };
}
async function savePublishState(s) {
  const val = JSON.stringify({ at: new Date().toISOString(), ...s });
  const ex = await db.query("SELECT key FROM settings WHERE key = 'publish_state'");
  if (ex.length) await db.query("UPDATE settings SET value = ? WHERE key = 'publish_state'", [val]);
  else await db.query("INSERT INTO settings (key, value) VALUES ('publish_state', ?)", [val]);
}
async function publishSafe() {
  let r;
  try { r = await publish(); } catch (e) { r = { ok: false, error: e.message }; }
  try { await savePublishState(r); } catch (e) { console.error(e); }
  return r;
}

// ---------- public API ----------
app.get('/api/store', wrap(async (req, res) => {
  const categories = await db.query('SELECT id, name FROM categories ORDER BY sort, id');
  const products = await db.query('SELECT * FROM products ORDER BY sort, id');
  res.set('Cache-Control', 'no-store');
  res.set('Access-Control-Allow-Origin', '*');
  res.json({ categories: categories.map(c => c.name), products: products.map(productOut) });
}));
app.get('/api/img/:id', wrap(async (req, res) => {
  const rows = await db.query('SELECT image_data FROM products WHERE id = ?', [Number(req.params.id)]);
  if (!rows.length || !rows[0].image_data) return res.status(404).end();
  const m = /^data:image\/(png|jpe?g|webp);base64,(.+)$/.exec(rows[0].image_data);
  if (!m) return res.status(404).end();
  res.set('Content-Type', 'image/' + m[1]);
  res.set('Cache-Control', 'public, max-age=300');
  res.set('Access-Control-Allow-Origin', '*');
  res.end(Buffer.from(m[2], 'base64'));
}));
app.get('/healthz', (req, res) => res.json({ ok: true }));

// ---------- admin API ----------
app.post('/api/admin/login', wrap(async (req, res) => {
  if (limited(req.ip)) return res.status(429).json({ error: 'محاولات كتير، جرب بعد ربع ساعة' });
  const { username, password } = req.body || {};
  const okUser = safeEq(String(username || ''), ADMIN_USER);
  const okPw = await checkPassword(password || '');
  if (!(okUser && okPw)) { fail(req.ip); return res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غلط' }); }
  fails.delete(req.ip);
  setCookie(res, 'session', await makeToken(), cookieOpts({ maxAge: 14 * 24 * 3600 }));
  res.json({ ok: true });
}));
app.get('/api/admin/me', wrap(async (req, res) => res.json({ authenticated: await isAuthed(req) })));
app.post('/api/admin/logout', (req, res) => { setCookie(res, 'session', '', cookieOpts({ maxAge: 0 })); res.json({ ok: true }); });
app.use('/api/admin', (req, res, next) => (req.path === '/login' || req.path === '/me' || req.path === '/logout') ? next() : requireAdmin(req, res, next));

app.get('/api/admin/products', wrap(async (req, res) => {
  const rows = await db.query('SELECT * FROM products ORDER BY sort, id');
  const st = await db.query("SELECT value FROM settings WHERE key = 'publish_state'");
  let publishState = null;
  try { publishState = st.length ? JSON.parse(st[0].value) : null; } catch (e) {}
  const cats = await db.query('SELECT id, name FROM categories ORDER BY sort, id');
  res.json({ products: rows.map(productOut), categories: cats.map(c => ({ id: c.id, name: c.name })), publishState });
}));
app.post('/api/admin/products', wrap(async (req, res) => {
  let d; try { d = cleanProduct(req.body || {}, false); } catch (e) { return bad(res, e); }
  const mx = await db.query('SELECT COALESCE(MAX(sort), 0) AS m FROM products');
  const rows = await db.query('INSERT INTO products (name, description, category_id, price, image_url, image_data, sort, created_at) VALUES (?,?,?,?,?,?,?,?) RETURNING id',
    [d.name, d.description || '', d.category_id, d.price, d.image_url || '', d.image_data || '', Number(mx[0].m) + 1, new Date().toISOString()]);
  const id = rows[0] ? rows[0].id : null;
  const pub = await publishSafe();
  res.json({ ok: true, id, publish: pub });
}));
app.patch('/api/admin/products/:id', wrap(async (req, res) => {
  let d; try { d = cleanProduct(req.body || {}, true); } catch (e) { return bad(res, e); }
  const keys = Object.keys(d);
  if (!keys.length) return res.status(400).json({ error: 'لا يوجد تغيير' });
  await db.query(`UPDATE products SET ${keys.map(k => k + ' = ?').join(', ')} WHERE id = ?`, [...keys.map(k => d[k]), Number(req.params.id)]);
  const pub = await publishSafe();
  res.json({ ok: true, publish: pub });
}));
app.delete('/api/admin/products/:id', wrap(async (req, res) => {
  await db.query('DELETE FROM products WHERE id = ?', [Number(req.params.id)]);
  const pub = await publishSafe();
  res.json({ ok: true, publish: pub });
}));
app.post('/api/admin/publish', wrap(async (req, res) => {
  const r = await publishSafe();
  if (!r.ok) return res.status(502).json(r);
  res.json(r);
}));
app.post('/api/admin/change-password', wrap(async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (!(await checkPassword(currentPassword || ''))) return res.status(400).json({ error: 'كلمة المرور الحالية غلط' });
  if (typeof newPassword !== 'string' || newPassword.length < 6) return res.status(400).json({ error: 'كلمة المرور الجديدة لازم تكون 6 حروف على الأقل' });
  const salt = crypto.randomBytes(16).toString('hex');
  const val = salt + ':' + hashPw(newPassword, salt);
  const ex = await db.query("SELECT key FROM settings WHERE key = 'admin_password'");
  if (ex.length) await db.query("UPDATE settings SET value = ? WHERE key = 'admin_password'", [val]);
  else await db.query("INSERT INTO settings (key, value) VALUES ('admin_password', ?)", [val]);
  setCookie(res, 'session', await makeToken(), cookieOpts({ maxAge: 14 * 24 * 3600 }));
  res.json({ ok: true, message: 'تم تغيير كلمة المرور' });
}));
app.use('/api', (req, res) => res.status(404).json({ error: 'غير موجود' }));

// ---------- admin page ----------
app.get(ADMIN_PATH, (req, res) => {
  res.set('X-Robots-Tag', 'noindex, nofollow');
  res.set('Cache-Control', 'no-store');
  res.sendFile(ADMIN_HTML);
});
app.get('/', (req, res) => res.redirect(ADMIN_PATH));
app.use((req, res) => res.status(404).send('Not found'));

const port = process.env.PORT || 3000;
db.init().then(() => {
  app.listen(port, () => console.log(`Listening on ${port} (db: ${db.mode}) admin at ${ADMIN_PATH}`));
}).catch(e => { console.error('DB init failed:', e.message); process.exit(1); });
