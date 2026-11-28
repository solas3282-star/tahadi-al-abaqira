-- تحدي العباقرة — D1 schema (stage 1)
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

-- overlay of teacher additions / edits / deletions on top of the bank inside the game file
CREATE TABLE IF NOT EXISTS qbank (
  id TEXT PRIMARY KEY,
  base_id TEXT,                -- set when editing or hiding a question that lives inside the game file
  grade TEXT NOT NULL,
  kind TEXT NOT NULL,          -- mcq | tf | essay
  world INTEGER NOT NULL DEFAULT 0,
  lv INTEGER NOT NULL DEFAULT 2,
  q TEXT NOT NULL DEFAULT '',
  opts TEXT NOT NULL DEFAULT '[]',
  ans TEXT NOT NULL DEFAULT '',
  expl TEXT NOT NULL DEFAULT '',
  cit TEXT NOT NULL DEFAULT '',
  deleted INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS qbank_grade ON qbank(grade, deleted);
CREATE UNIQUE INDEX IF NOT EXISTS qbank_base ON qbank(base_id) WHERE base_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS students (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  phone TEXT NOT NULL,
  grade TEXT,
  consent INTEGER NOT NULL DEFAULT 0,
  device TEXT,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  prog TEXT NOT NULL DEFAULT '{}',
  deleted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS students_phone ON students(phone);

CREATE TABLE IF NOT EXISTS sessions (
  tok TEXT PRIMARY KEY,        -- sha256 of the bearer token
  role TEXT NOT NULL,          -- student | admin
  ref TEXT,
  exp INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_ref ON sessions(role, ref);

CREATE TABLE IF NOT EXISTS rl (
  k TEXT PRIMARY KEY,
  n INTEGER NOT NULL DEFAULT 0,
  exp INTEGER NOT NULL
);
