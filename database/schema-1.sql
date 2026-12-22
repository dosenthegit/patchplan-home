-- Patchplan Home database, schema 1 (3.3.0). Applied only to an empty database by database.mjs,
-- which also records the identity and the schema number. Never edit a released schema file:
-- a later release adds database/migrate-<n>.sql and a new number.

CREATE TABLE rollout_workspace (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  revision INTEGER NOT NULL,
  payload TEXT NOT NULL
);

CREATE TABLE security_audit (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  role TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  status INTEGER NOT NULL,
  subject TEXT NOT NULL DEFAULT ''
);

CREATE TABLE schedule_runner (
  host TEXT NOT NULL,
  channel TEXT NOT NULL,
  token_hash BLOB NOT NULL UNIQUE,
  last_seen INTEGER,
  guard_version TEXT,
  agent_api INTEGER,
  agent_version TEXT,
  local_hold TEXT,
  PRIMARY KEY (host, channel)
);

CREATE TABLE schedule_plan (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  action TEXT NOT NULL,
  packages TEXT NOT NULL,
  targets TEXT NOT NULL,
  wall TEXT NOT NULL,
  repeat TEXT NOT NULL,
  window_minutes INTEGER NOT NULL,
  parallel INTEGER NOT NULL,
  next_due INTEGER,
  cancelled INTEGER NOT NULL DEFAULT 0,
  revision INTEGER NOT NULL DEFAULT 0,
  deleted INTEGER NOT NULL DEFAULT 0,
  host_delay_minutes INTEGER NOT NULL DEFAULT 0,
  membership TEXT,
  pilots TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE schedule_run (
  id TEXT PRIMARY KEY,
  plan_id TEXT NOT NULL REFERENCES schedule_plan(id),
  due INTEGER NOT NULL,
  deadline INTEGER NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '',
  packages TEXT NOT NULL DEFAULT '[]',
  parallel INTEGER NOT NULL DEFAULT 1,
  host_delay_minutes INTEGER NOT NULL DEFAULT 0,
  UNIQUE (plan_id, due)
);

CREATE TABLE schedule_result (
  run_id TEXT NOT NULL REFERENCES schedule_run(id),
  host TEXT NOT NULL,
  hostname TEXT NOT NULL,
  channel TEXT NOT NULL,
  state TEXT NOT NULL,
  started INTEGER,
  finished INTEGER,
  report TEXT,
  reservation TEXT,
  reservation_expires INTEGER,
  target_order INTEGER NOT NULL DEFAULT 0,
  late_report TEXT,
  PRIMARY KEY (run_id, host)
);

CREATE TABLE runner_inventory (
  host TEXT NOT NULL,
  channel TEXT NOT NULL,
  received INTEGER NOT NULL,
  update_state TEXT NOT NULL,
  total INTEGER NOT NULL,
  payload TEXT NOT NULL,
  scan_requested INTEGER,
  scan_error TEXT,
  scan_error_at INTEGER,
  scan_started_at INTEGER,
  scan_attempt TEXT,
  scan_offered_at INTEGER,
  PRIMARY KEY (host, channel)
);

CREATE TABLE patch_management_request (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  plan_id TEXT NOT NULL REFERENCES schedule_plan(id)
);

CREATE TABLE agent_enrollment (
  host TEXT NOT NULL,
  channel TEXT NOT NULL,
  token_hash BLOB UNIQUE NOT NULL,
  fingerprint TEXT NOT NULL,
  expires INTEGER NOT NULL,
  PRIMARY KEY(host,channel)
);

CREATE TABLE host_removal (
  id TEXT PRIMARY KEY,
  host TEXT NOT NULL UNIQUE,
  hostname TEXT NOT NULL,
  requested INTEGER NOT NULL,
  finished INTEGER
);

CREATE TABLE host_removal_channel (
  removal_id TEXT NOT NULL REFERENCES host_removal(id),
  channel TEXT NOT NULL,
  state TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  updated INTEGER NOT NULL,
  PRIMARY KEY(removal_id,channel)
);

CREATE TABLE host_agent_event (
  id INTEGER PRIMARY KEY,
  host TEXT NOT NULL,
  channel TEXT NOT NULL,
  recorded INTEGER NOT NULL,
  kind TEXT NOT NULL,
  message TEXT NOT NULL
);

CREATE TABLE agent_uninstalled (
  host TEXT NOT NULL,
  channel TEXT NOT NULL,
  uninstalled_at INTEGER NOT NULL,
  PRIMARY KEY(host,channel)
);

CREATE TABLE host_boot (
  host TEXT PRIMARY KEY,
  boot INTEGER NOT NULL
);

CREATE TABLE patch_exception (
  channel TEXT,
  package TEXT COLLATE NOCASE,
  host_group TEXT,
  reason TEXT,
  expires INTEGER,
  PRIMARY KEY(channel,package,host_group)
);

CREATE TABLE offer_history (
  host TEXT,
  channel TEXT,
  package TEXT,
  version TEXT,
  installed TEXT,
  first_seen INTEGER,
  last_seen INTEGER,
  resolved INTEGER,
  security INTEGER
);

CREATE TABLE pilot_gate (
  run_id TEXT PRIMARY KEY REFERENCES schedule_run(id),
  state TEXT NOT NULL
);

CREATE TABLE trivy_scan (
  host TEXT PRIMARY KEY,
  available INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER,
  interval INTEGER NOT NULL DEFAULT 0,
  queued INTEGER,
  next_due INTEGER,
  lease TEXT,
  expires INTEGER,
  received INTEGER,
  result TEXT
);

CREATE TABLE trivy_input (
  host TEXT PRIMARY KEY REFERENCES trivy_scan(host) ON DELETE CASCADE,
  lease TEXT NOT NULL,
  payload TEXT NOT NULL
);

CREATE TABLE ops_expected (
  host TEXT,
  run TEXT,
  payload TEXT,
  PRIMARY KEY(host,run)
);

CREATE TABLE ops_config (
  id INTEGER PRIMARY KEY,
  revision INTEGER,
  settings TEXT
);

CREATE TABLE ops_owner (
  plan TEXT PRIMARY KEY,
  actor TEXT
);

CREATE TABLE ops_baseline (
  host TEXT,
  channel TEXT,
  payload TEXT,
  PRIMARY KEY(host,channel)
);

CREATE TABLE ops_change (
  id INTEGER PRIMARY KEY,
  host TEXT,
  channel TEXT,
  at INTEGER,
  package TEXT,
  before TEXT,
  after TEXT
);

CREATE TABLE ops_state (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE schedule_pilot (
  run_id TEXT NOT NULL REFERENCES schedule_run(id),
  host TEXT NOT NULL,
  PRIMARY KEY(run_id,host)
);

CREATE TABLE install_request (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  result TEXT NOT NULL
);

CREATE TABLE report_definition (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  recipients TEXT NOT NULL,
  scope TEXT NOT NULL,
  days INTEGER NOT NULL,
  cadence TEXT NOT NULL,
  wall TEXT NOT NULL,
  next_due INTEGER,
  enabled INTEGER NOT NULL,
  revision INTEGER NOT NULL DEFAULT 0,
  kind TEXT NOT NULL DEFAULT 'patch'
);

CREATE TABLE report_delivery (
  id TEXT PRIMARY KEY,
  report_id TEXT NOT NULL,
  name TEXT NOT NULL,
  recipients TEXT NOT NULL,
  sender TEXT NOT NULL,
  trigger TEXT NOT NULL,
  due INTEGER,
  started INTEGER NOT NULL,
  finished INTEGER,
  status TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  UNIQUE (report_id,due)
);

CREATE INDEX schedule_ready ON schedule_result(host, state, channel);
CREATE INDEX schedule_runs ON schedule_run(due DESC);
CREATE INDEX host_agent_event_recent ON host_agent_event(host,id DESC);
CREATE UNIQUE INDEX open_offer ON offer_history(host,channel,package,version) WHERE resolved IS NULL;
CREATE INDEX ops_history ON ops_change(host,id DESC);
CREATE INDEX ops_jobs ON schedule_result(host,channel,finished DESC);
CREATE INDEX ops_age ON offer_history(host,resolved,first_seen);
CREATE INDEX report_due ON report_definition (enabled,next_due);
CREATE INDEX report_delivery_recency ON report_delivery (started DESC);
