-- تحدي العباقرة — D1 schema (stage 3): subscription requests + activation audit (additive only)
CREATE TABLE IF NOT EXISTS sub_requests (
  id TEXT PRIMARY KEY,
  student_id TEXT NOT NULL,
  scode TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  plan TEXT NOT NULL,
  price INTEGER NOT NULL,
  days INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',   -- pending | paid | activated | cancelled
  created_at INTEGER NOT NULL,
  paid_at INTEGER,
  code_id TEXT,
  activated_at INTEGER
);
CREATE INDEX IF NOT EXISTS sub_requests_student ON sub_requests(student_id, status);
CREATE INDEX IF NOT EXISTS sub_requests_status ON sub_requests(status, created_at);
CREATE TABLE IF NOT EXISTS sub_events (
  id TEXT PRIMARY KEY,
  student_id TEXT NOT NULL,
  code_id TEXT,
  kind TEXT NOT NULL,                       -- activate | transfer_in | transfer_out
  plan TEXT NOT NULL,
  starts_at INTEGER NOT NULL,
  ends_at INTEGER NOT NULL,
  at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sub_events_student ON sub_events(student_id);
ALTER TABLE students ADD COLUMN scode TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS students_scode ON students(scode) WHERE scode IS NOT NULL;
ALTER TABLE codes ADD COLUMN request_id TEXT;
