-- مجتمع العباقرة — مخطط قاعدة البيانات (Cloudflare D1 / SQLite)
-- المرحلة 1-4: الملفات الاجتماعية، الأصدقاء، الحظر، التقدم، الترتيب

CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  nickname      TEXT NOT NULL,
  nick_lower    TEXT NOT NULL UNIQUE,
  avatar        TEXT NOT NULL DEFAULT 'owl',
  grade         TEXT NOT NULL DEFAULT 'g2',        -- g1 | g2
  friend_code   TEXT NOT NULL UNIQUE,
  token_hash    TEXT NOT NULL UNIQUE,              -- SHA-256 للرمز السري، لا يُخزَّن الرمز نفسه
  show_progress INTEGER NOT NULL DEFAULT 1,        -- إظهار التقدم للأصدقاء
  searchable    INTEGER NOT NULL DEFAULT 1,        -- ظهوره في البحث بالاسم
  created_at    INTEGER NOT NULL,
  last_seen     INTEGER NOT NULL
);

-- كل صف = أفضل نتيجة لدرس واحد (لا يُحتسب الدرس مرتين)
CREATE TABLE IF NOT EXISTS lesson_progress (
  user_id    INTEGER NOT NULL,
  grade      TEXT NOT NULL,
  world      INTEGER NOT NULL,
  best_pct   REAL NOT NULL,
  completed  INTEGER NOT NULL DEFAULT 0,           -- 1 عند 60% فأكثر
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, grade, world)
);

CREATE TABLE IF NOT EXISTS unit_progress (
  user_id INTEGER NOT NULL,
  grade   TEXT NOT NULL,
  unit    INTEGER NOT NULL,
  done_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, grade, unit)
);

-- سجل كل زيادة في XP (للترتيب اليومي والأسبوعي)
CREATE TABLE IF NOT EXISTS xp_events (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  grade   TEXT NOT NULL,
  delta   INTEGER NOT NULL,
  reason  TEXT NOT NULL,                           -- lesson | lesson_done | unit
  ts      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_xp_user_ts ON xp_events(user_id, ts);
CREATE INDEX IF NOT EXISTS ix_xp_ts ON xp_events(ts);

-- إجمالي XP مخزَّن ومُحدَّث فقط من الخادم
CREATE TABLE IF NOT EXISTS user_stats (
  user_id      INTEGER PRIMARY KEY,
  xp           INTEGER NOT NULL DEFAULT 0,
  lessons_done INTEGER NOT NULL DEFAULT 0,
  units_done   INTEGER NOT NULL DEFAULT 0,
  quizzes      INTEGER NOT NULL DEFAULT 0,
  last_award   TEXT
);

CREATE TABLE IF NOT EXISTS friend_requests (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  from_id    INTEGER NOT NULL,
  to_id      INTEGER NOT NULL,
  status     TEXT NOT NULL DEFAULT 'pending',      -- pending | accepted | declined | cancelled
  created_at INTEGER NOT NULL,
  UNIQUE (from_id, to_id)
);

-- الصداقة تُخزَّن بترتيب ثابت (a < b) فلا تتكرر
CREATE TABLE IF NOT EXISTS friends (
  user_a     INTEGER NOT NULL,
  user_b     INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_a, user_b),
  CHECK (user_a < user_b)
);
CREATE INDEX IF NOT EXISTS ix_friends_b ON friends(user_b);

CREATE TABLE IF NOT EXISTS blocks (
  blocker_id INTEGER NOT NULL,
  blocked_id INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (blocker_id, blocked_id)
);

CREATE TABLE IF NOT EXISTS reports (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  reporter_id INTEGER NOT NULL,
  target_id   INTEGER NOT NULL,
  reason      TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);

-- لتحديد معدل الطلبات (منع الإساءة)
CREATE TABLE IF NOT EXISTS rate_log (
  user_id INTEGER NOT NULL,
  action  TEXT NOT NULL,
  ts      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_rate ON rate_log(user_id, action, ts);

-- ================= المرحلة 5-8: المجموعات والحائط والإشعارات =================
CREATE TABLE IF NOT EXISTS groups (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  cover       TEXT NOT NULL DEFAULT 'violet',
  is_public   INTEGER NOT NULL DEFAULT 0,
  invite_code TEXT NOT NULL UNIQUE,
  owner_id    INTEGER NOT NULL,
  weekly_goal INTEGER NOT NULL DEFAULT 2000,       -- هدف XP الأسبوعي للمجموعة
  created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS group_members (
  group_id  INTEGER NOT NULL,
  user_id   INTEGER NOT NULL,
  role      TEXT NOT NULL DEFAULT 'member',        -- owner | mod | member
  joined_at INTEGER NOT NULL,
  PRIMARY KEY (group_id, user_id)
);
CREATE INDEX IF NOT EXISTS ix_gm_user ON group_members(user_id);
CREATE TABLE IF NOT EXISTS group_invites (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  group_id   INTEGER NOT NULL,
  from_id    INTEGER NOT NULL,
  to_id      INTEGER NOT NULL,
  status     TEXT NOT NULL DEFAULT 'pending',      -- pending | accepted | declined
  created_at INTEGER NOT NULL,
  UNIQUE (group_id, to_id)
);
CREATE TABLE IF NOT EXISTS group_goal_awards (
  group_id   INTEGER NOT NULL,
  week_start INTEGER NOT NULL,
  kind       TEXT NOT NULL,                        -- near | done
  ts         INTEGER NOT NULL,
  PRIMARY KEY (group_id, week_start, kind)
);
-- حائط العباقرة: كل صف ناتج عن حدث حقيقي سجّله الخادم
CREATE TABLE IF NOT EXISTS feed (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id  INTEGER,                                -- صاحب الإنجاز (NULL لإنجازات المجموعة)
  group_id INTEGER,
  kind     TEXT NOT NULL,                          -- lesson_done | unit | level_up | group_goal
  data     TEXT NOT NULL DEFAULT '{}',
  ts       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_feed_user ON feed(user_id, ts);
CREATE INDEX IF NOT EXISTS ix_feed_group ON feed(group_id, ts);
CREATE TABLE IF NOT EXISTS reactions (
  feed_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  type    TEXT NOT NULL,                           -- great | well | hero | go | deserve
  ts      INTEGER NOT NULL,
  PRIMARY KEY (feed_id, user_id)
);
CREATE TABLE IF NOT EXISTS notifications (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  kind    TEXT NOT NULL,
  data    TEXT NOT NULL DEFAULT '{}',
  is_read INTEGER NOT NULL DEFAULT 0,
  ts      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_notif_user ON notifications(user_id, is_read, ts);
