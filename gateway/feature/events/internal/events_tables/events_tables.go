// Package events_tables defines the tables of the events, the incidents and the hourly summaries in
// schild.db. The queries are in stored_events, those of the summaries in internal.
package events_tables

import "github.com/deutschland-schild/schild/gateway/feature/storage/table_definitions"

// Tables are the tables for the storage. Its clean-up knows them by their names, because it
// deletes by age and by size (storage/store/retention.go, capacity.go).
func Tables() table_definitions.TablesOfFeature {
	return table_definitions.TablesOfFeature{
		Name:       "events",
		Baseline:   baseline,
		Migrations: []table_definitions.Migration{{Name: "incident_sources_json", SQL: SourcesAsJSONMigration}},
	}
}

// AlertCondition holds for the events that are an alert. It is written as literals, so that
// SQLite can use the partial indexes below for a query with the same condition.
const AlertCondition = `(type IN ('schild.request.blocked.v1', 'schild.behaviour.triggered.v1', 'schild.ratelimit.exceeded.v1') OR (type = 'schild.request.evaluated.v1' AND outcome = 'would_block'))`

// NetClassExpression is the net class of the client of an event.
const NetClassExpression = `json_extract(CAST(body AS TEXT), '$.data.client.geo.net_class')`

// WaveCondition holds for the start and the end of a distributed wave.
const WaveCondition = `type IN ('schild.distributed.detected.v1', 'schild.distributed.ended.v1')`

// baseline never changes: a change is a migration. The website of every event and incident is in the site columns, with indexes on
// (site, seq) for the event lists, and on (site, time) for the alert feed and the incidents
// (v0.5, FEAT-04).
//
// The events_alert indexes are behind "Letzte Alarme" (listAlerts), and events_wave behind the
// wave annotations. With a million events a filter that rarely matches walked the (site, time)
// index of every event of the website and filtered the event type afterwards (up to 978 ms). So
// every supported filter has an index that holds the alert events only: partial indexes on
// events for site, country, ASN, path and net class, and event_rules (rule, site, time) for the
// rule filter, kept by a trigger on delete.
const baseline = `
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
CREATE INDEX events_alert ON events(site, time_ms) WHERE ` + AlertCondition + `;
CREATE INDEX events_alert_country ON events(site, country, time_ms) WHERE ` + AlertCondition + `;
CREATE INDEX events_alert_asn ON events(site, asn, time_ms) WHERE ` + AlertCondition + `;
CREATE INDEX events_alert_path ON events(site, path, time_ms) WHERE ` + AlertCondition + `;
CREATE INDEX events_alert_net ON events(site, ` + NetClassExpression + `, time_ms) WHERE ` + AlertCondition + `;
CREATE INDEX events_wave ON events(site, time_ms) WHERE ` + WaveCondition + `;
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
`

// SourcesAsJSONMigration writes the sources of an incident as a JSON array in place of
// ",a,b,". It is a migration, so it never changes.
const SourcesAsJSONMigration = `UPDATE incidents SET sources = CASE WHEN trim(sources, ',') = '' THEN '[]' ELSE
  '["' || replace(replace(replace(trim(sources, ','), '\', '\\'), '"', '\"'), ',', '","') || '"]' END;
`
