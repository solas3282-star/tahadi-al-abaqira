-- تحدي العباقرة — D1 schema (stage 2): subscriptions + friend challenges
CREATE TABLE IF NOT EXISTS codes (
  id TEXT PRIMARY KEY,
  code TEXT UNIQUE NOT NULL,
  plan TEXT NOT NULL,                 -- m | y | gift
  days INTEGER NOT NULL,
  grade TEXT NOT NULL DEFAULT 'any',  -- g1 | g2 | any
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  used_by TEXT,
  used_at INTEGER,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS codes_code ON codes(code);
CREATE INDEX IF NOT EXISTS codes_used_by ON codes(used_by);

CREATE TABLE IF NOT EXISTS challenges (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  grade TEXT NOT NULL,
  qs TEXT NOT NULL,                   -- JSON array of embedded-question baseIds
  score INTEGER NOT NULL,
  total INTEGER NOT NULL,
  plays TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  exp INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS challenges_exp ON challenges(exp);

-- stage-2 columns on students (live apply tolerates "duplicate column name")
ALTER TABLE students ADD COLUMN sub_plan TEXT NOT NULL DEFAULT '';
ALTER TABLE students ADD COLUMN sub_until INTEGER NOT NULL DEFAULT 0;
ALTER TABLE students ADD COLUMN sub_grade TEXT NOT NULL DEFAULT '';
