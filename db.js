// Data layer: PostgreSQL when DATABASE_URL is set, local SQLite file otherwise (dev only).
const usePg = !!process.env.DATABASE_URL;
let impl;
if (usePg) {
  const { Pool } = require('pg');
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: /localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL) ? false : { rejectUnauthorized: false },
    max: 4
  });
  let n;
  impl = {
    mode: 'postgres',
    async query(sql, params = []) {
      n = 0;
      const text = sql.replace(/\?/g, () => '$' + (++n));
      const r = await pool.query(text, params);
      return r.rows;
    }
  };
} else {
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(process.env.SQLITE_FILE || 'data.sqlite');
  impl = {
    mode: 'sqlite',
    async query(sql, params = []) {
      const st = db.prepare(sql);
      if (st.columns().length > 0 || /^\s*select/i.test(sql)) return st.all(...params);
      st.run(...params);
      return [];
    }
  };
}
const AUTO = usePg ? 'SERIAL PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
const NUM = usePg ? 'DOUBLE PRECISION' : 'REAL';

const CATEGORIES = ['سلاسل', 'غوايش', 'عقود', 'خواتم', 'حلقان', 'دبل', 'أطقم', 'دلايات', 'استانلس'];
const SEED = [
  ['سلسلة إيطالي', 'سلاسل', 'دهب صيني', 120, '9634289'],
  ['سلسلة فرنسي رفيعة', 'سلاسل', 'دهب صيني', 90, '9482097'],
  ['سلسلة بدلاية اسم', 'سلاسل', 'دهب صيني', 150, '12194263'],
  ['غويشة مبرومة', 'غوايش', 'دهب صيني', 110, '4155249'],
  ['غويشة مجوفة', 'غوايش', 'دهب صيني', 100, '32989026'],
  ['إسورة عريضة', 'غوايش', 'دهب صيني', 140, '12579906'],
  ['عقد لازم', 'عقود', 'دهب صيني', 180, '7959813'],
  ['عقد قلب', 'عقود', 'دهب صيني', 130, '8003839'],
  ['خاتم سوليتير', 'خواتم', 'دهب صيني', 70, '12194374'],
  ['خاتم سادة', 'خواتم', 'دهب صيني', 80, '15727970'],
  ['خاتم فص', 'خواتم', 'دهب صيني', 95, '18362753'],
  ['حلق حلقة', 'حلقان', 'دهب صيني', 60, '12144990'],
  ['حلق فص', 'حلقان', 'دهب صيني', 65, '20074769'],
  ['حلق طويل', 'حلقان', 'دهب صيني', 85, '12194360'],
  ['دبلة سادة', 'دبل', 'دهب صيني', 75, '6522302'],
  ['دبلة منقوشة', 'دبل', 'دهب صيني', 90, '2219195'],
  ['طقم عروسة', 'أطقم', 'دهب صيني', 350, '28347078'],
  ['طقم شبكة', 'أطقم', 'دهب صيني', 420, '29502924'],
  ['دلاية حرف', 'دلايات', 'دهب صيني', 70, '10217938'],
  ['دلاية عين / كف', 'دلايات', 'دهب صيني', 85, '4595723'],
  ['سلسلة استانلس', 'استانلس', 'استانلس ستيل', 110, '16124724'],
  ['إسورة رجالي', 'استانلس', 'استانلس ستيل', 130, '190819'],
  ['خاتم استانلس', 'استانلس', 'استانلس ستيل', 60, '5370646'],
  ['دبلة استانلس', 'استانلس', 'استانلس ستيل', 55, '15770850'],
  ['حلق استانلس', 'استانلس', 'استانلس ستيل', 50, '7451619'],
  ['محبس بحروف', 'استانلس', 'استانلس ستيل', 90, '15691536']
];
const pexels = id => 'https://images.pexels.com/photos/' + id + '/pexels-photo-' + id + '.jpeg?auto=compress&cs=tinysrgb&w=500&h=400&fit=crop';

async function init() {
  const q = impl.query;
  await q(`CREATE TABLE IF NOT EXISTS categories (id ${AUTO}, name TEXT NOT NULL, sort INTEGER NOT NULL DEFAULT 0)`);
  await q(`CREATE TABLE IF NOT EXISTS products (id ${AUTO}, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', category_id INTEGER, price ${NUM} NOT NULL, image_url TEXT NOT NULL DEFAULT '', image_data TEXT NOT NULL DEFAULT '', sort INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)`);
  try { await q('ALTER TABLE products ALTER COLUMN price DROP NOT NULL'); } catch (e) { /* already nullable, or sqlite */ }
  await q(`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
  const c = await q('SELECT COUNT(*) AS c FROM categories');
  if (Number(c[0].c) === 0) {
    for (let i = 0; i < CATEGORIES.length; i++) await q('INSERT INTO categories (name, sort) VALUES (?, ?)', [CATEGORIES[i], i]);
  }
  const p = await q('SELECT COUNT(*) AS c FROM products');
  const seeded = await q("SELECT key FROM settings WHERE key = 'seeded'");
  // بنزرع المنتجات التجريبية مرة واحدة بس في قاعدة بيانات جديدة، مش كل مرة السيرفر يقوم
  if (Number(p[0].c) === 0 && !seeded.length) {
    const cats = await q('SELECT id, name FROM categories');
    const byName = new Map(cats.map(r => [r.name, r.id]));
    let i = 0;
    for (const [name, cat, desc, price, photo] of SEED) {
      await q('INSERT INTO products (name, description, category_id, price, image_url, image_data, sort, created_at) VALUES (?,?,?,?,?,?,?,?)',
        [name, desc, byName.get(cat) || null, price, pexels(photo), '', i++, new Date().toISOString()]);
    }
  }
  if (!seeded.length) await q("INSERT INTO settings (key, value) VALUES ('seeded', ?)", [new Date().toISOString()]);
}
impl.init = init;
impl.CATEGORIES = CATEGORIES;
module.exports = impl;
