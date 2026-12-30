-- schild.db as the releases with schema version 5 made it (ADR-0011). Never edited.
CREATE TABLE exceptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL,
  sources TEXT NOT NULL,
  expires_ms INTEGER NOT NULL,
  incident TEXT NOT NULL DEFAULT ''
);
CREATE TABLE allowlist (
  id TEXT PRIMARY KEY,
  ip TEXT NOT NULL DEFAULT '',
  cidr TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  label TEXT NOT NULL,
  level TEXT NOT NULL,
  expires TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  source TEXT NOT NULL
);
CREATE TABLE kv (
  k TEXT PRIMARY KEY,
  v BLOB NOT NULL
);
CREATE TABLE agent_tokens (
  id TEXT PRIMARY KEY,
  hash TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL,
  revoked_ms INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE agent_calls (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  token_id TEXT NOT NULL,
  time_ms INTEGER NOT NULL,
  op TEXT NOT NULL,
  status INTEGER NOT NULL,
  rows INTEGER NOT NULL,
  bytes INTEGER NOT NULL,
  n INTEGER NOT NULL
);
CREATE INDEX agent_calls_time ON agent_calls(time_ms);
CREATE TABLE config_changes (
  time_ms INTEGER NOT NULL,
  mode_from TEXT NOT NULL DEFAULT '',
  mode_to TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL
);
CREATE INDEX config_changes_time ON config_changes(time_ms);
CREATE TABLE events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  time_ms INTEGER NOT NULL,
  type TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  ip_key TEXT NOT NULL DEFAULT '',
  ip_truncated INTEGER NOT NULL DEFAULT 0,
  country TEXT NOT NULL DEFAULT '',
  asn INTEGER NOT NULL DEFAULT 0,
  method TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  path TEXT NOT NULL DEFAULT '',
  status INTEGER NOT NULL DEFAULT 0,
  score INTEGER NOT NULL DEFAULT 0,
  outcome TEXT NOT NULL DEFAULT '',
  rules TEXT NOT NULL DEFAULT '',
  incident TEXT NOT NULL DEFAULT '',
  session TEXT NOT NULL DEFAULT '',
  ua TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  body BLOB NOT NULL,
  site TEXT NOT NULL DEFAULT '',
  cls INTEGER NOT NULL
);
CREATE INDEX events_time ON events(time_ms);
CREATE INDEX events_ip ON events(ip_key, seq);
CREATE INDEX events_incident ON events(incident) WHERE incident != '';
CREATE INDEX events_type ON events(type, seq);
CREATE INDEX events_outcome ON events(outcome, seq);
CREATE INDEX events_session ON events(session, seq) WHERE session != '';
CREATE INDEX events_country ON events(country, seq);
CREATE INDEX events_trunc ON events(ip_truncated, time_ms);
CREATE INDEX events_cap ON events(cls, time_ms, id);
CREATE TABLE incidents (
  incident TEXT PRIMARY KEY,
  event_id TEXT NOT NULL,
  time_ms INTEGER NOT NULL,
  ip TEXT NOT NULL,
  status TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  sources TEXT NOT NULL DEFAULT '',
  unblocked_ms INTEGER NOT NULL DEFAULT 0,
  allowlist_entry TEXT NOT NULL DEFAULT '',
  site TEXT NOT NULL DEFAULT '',
  count INTEGER NOT NULL,
  first_ms INTEGER NOT NULL,
  last_ms INTEGER NOT NULL
);
CREATE INDEX incidents_ip ON incidents(ip);
CREATE INDEX incidents_time ON incidents(time_ms);
CREATE INDEX events_site ON events(site, seq);
CREATE INDEX events_site_time ON events(site, time_ms);
CREATE INDEX incidents_site ON incidents(site, time_ms);
CREATE INDEX events_ip_site ON events(ip_key, site, time_ms);
CREATE INDEX events_alert ON events(site, time_ms) WHERE (type IN ('schild.request.blocked.v1', 'schild.behaviour.triggered.v1', 'schild.ratelimit.exceeded.v1') OR (type = 'schild.request.evaluated.v1' AND outcome = 'would_block'));
CREATE INDEX events_alert_country ON events(site, country, time_ms) WHERE (type IN ('schild.request.blocked.v1', 'schild.behaviour.triggered.v1', 'schild.ratelimit.exceeded.v1') OR (type = 'schild.request.evaluated.v1' AND outcome = 'would_block'));
CREATE INDEX events_alert_asn ON events(site, asn, time_ms) WHERE (type IN ('schild.request.blocked.v1', 'schild.behaviour.triggered.v1', 'schild.ratelimit.exceeded.v1') OR (type = 'schild.request.evaluated.v1' AND outcome = 'would_block'));
CREATE INDEX events_alert_path ON events(site, path, time_ms) WHERE (type IN ('schild.request.blocked.v1', 'schild.behaviour.triggered.v1', 'schild.ratelimit.exceeded.v1') OR (type = 'schild.request.evaluated.v1' AND outcome = 'would_block'));
CREATE INDEX events_alert_net ON events(site, json_extract(CAST(body AS TEXT), '$.data.client.geo.net_class'), time_ms) WHERE (type IN ('schild.request.blocked.v1', 'schild.behaviour.triggered.v1', 'schild.ratelimit.exceeded.v1') OR (type = 'schild.request.evaluated.v1' AND outcome = 'would_block'));
CREATE INDEX events_wave ON events(site, time_ms) WHERE type IN ('schild.distributed.detected.v1', 'schild.distributed.ended.v1');
CREATE TABLE event_rules (
  rule TEXT NOT NULL,
  site TEXT NOT NULL,
  time_ms INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  PRIMARY KEY (rule, site, time_ms, seq)
) WITHOUT ROWID;
CREATE INDEX event_rules_seq ON event_rules(seq);
CREATE TRIGGER event_rules_delete AFTER DELETE ON events WHEN old.rules != '' BEGIN
  DELETE FROM event_rules WHERE seq = old.seq;
END;
CREATE TABLE summaries (
  hour INTEGER NOT NULL,
  outcome TEXT NOT NULL,
  country TEXT NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (hour, outcome, country)
);
CREATE TABLE users (
  name TEXT PRIMARY KEY,
  hash TEXT NOT NULL,
  role TEXT NOT NULL,
  created_ms INTEGER NOT NULL
);
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user TEXT NOT NULL,
  csrf TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  expires_ms INTEGER NOT NULL
);
CREATE TABLE kept_blocks (
  client_key TEXT PRIMARY KEY,
  key_bits INTEGER NOT NULL,
  net_class TEXT NOT NULL,
  source TEXT NOT NULL,
  level INTEGER NOT NULL,
  duration_s INTEGER NOT NULL,
  since_ms INTEGER NOT NULL,
  until_ms INTEGER NOT NULL,
  incident TEXT NOT NULL DEFAULT ''
, own INTEGER NOT NULL DEFAULT -1);
CREATE TABLE rule_decisions (
  repository  TEXT NOT NULL,
  rule        TEXT NOT NULL,
  kind        TEXT NOT NULL,
  version     TEXT NOT NULL DEFAULT '',
  by          TEXT NOT NULL,
  token_id    TEXT NOT NULL DEFAULT '',
  token_label TEXT NOT NULL DEFAULT '',
  note        TEXT NOT NULL DEFAULT '',
  at          INTEGER NOT NULL,
  PRIMARY KEY (repository, rule, kind)
);
CREATE TABLE schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_ms INTEGER NOT NULL
);
CREATE TABLE cluster_outbox (
  incident TEXT PRIMARY KEY,
  at_ms INTEGER NOT NULL
);
CREATE TABLE audit_outbox (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  time_ms INTEGER NOT NULL,
  class TEXT NOT NULL,
  body BLOB NOT NULL
);
CREATE TABLE audit_state (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);
CREATE TABLE audit_config (
  source TEXT NOT NULL,
  k TEXT NOT NULL,
  digest TEXT NOT NULL,
  PRIMARY KEY (source, k)
);
CREATE TABLE dynamic_routes (
  id TEXT PRIMARY KEY,
  place INTEGER NOT NULL,
  route TEXT NOT NULL,
  hand_over INTEGER NOT NULL
);
INSERT INTO schema_migrations(version, name, applied_ms) VALUES(1, 'baseline', 0);
INSERT INTO schema_migrations(version, name, applied_ms) VALUES(2, 'cluster_outbox', 0);
INSERT INTO schema_migrations(version, name, applied_ms) VALUES(3, 'audit_log', 0);
INSERT INTO schema_migrations(version, name, applied_ms) VALUES(4, 'dynamic_routes', 0);
INSERT INTO schema_migrations(version, name, applied_ms) VALUES(5, 'incident_sources_json', 0);
PRAGMA user_version = 5;
