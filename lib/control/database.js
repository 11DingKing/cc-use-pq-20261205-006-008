import { DatabaseSync } from 'node:sqlite';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS operators (
  id TEXT PRIMARY KEY,
  institution TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('sender', 'recipient'))
) STRICT;

CREATE TABLE IF NOT EXISTS credentials (
  fingerprint TEXT PRIMARY KEY,
  operator TEXT NOT NULL REFERENCES operators(id),
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1))
) STRICT;

CREATE TABLE IF NOT EXISTS routes (
  id TEXT PRIMARY KEY,
  sender TEXT NOT NULL REFERENCES operators(id),
  recipient TEXT NOT NULL REFERENCES operators(id),
  current INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS revisions (
  route TEXT NOT NULL REFERENCES routes(id),
  revision INTEGER NOT NULL,
  purpose TEXT NOT NULL,
  sealing_key TEXT NOT NULL,
  sealing_fingerprint TEXT NOT NULL,
  lifetime INTEGER NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  recorded_at INTEGER NOT NULL,
  PRIMARY KEY (route, revision)
) STRICT;

CREATE TABLE IF NOT EXISTS deliveries (
  id INTEGER PRIMARY KEY,
  sender TEXT NOT NULL REFERENCES operators(id),
  recipient TEXT NOT NULL REFERENCES operators(id),
  request TEXT NOT NULL,
  route TEXT NOT NULL,
  revision INTEGER NOT NULL,
  envelope_digest TEXT NOT NULL,
  envelope_json TEXT NOT NULL,
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','acknowledged','withdrawn','rejected')),
  UNIQUE (sender, request),
  FOREIGN KEY (route, revision) REFERENCES revisions(route, revision)
) STRICT;
CREATE INDEX IF NOT EXISTS deliveries_by_recipient ON deliveries(recipient, id DESC);
CREATE INDEX IF NOT EXISTS deliveries_by_sender ON deliveries(sender, id DESC);
CREATE INDEX IF NOT EXISTS deliveries_by_revision ON deliveries(route, revision, state);

CREATE TABLE IF NOT EXISTS leases (
  id TEXT PRIMARY KEY,
  delivery INTEGER NOT NULL REFERENCES deliveries(id),
  operator TEXT NOT NULL REFERENCES operators(id),
  credential TEXT NOT NULL REFERENCES credentials(fingerprint),
  offered INTEGER NOT NULL,
  deadline INTEGER NOT NULL,
  downloaded_at INTEGER,
  finished_at INTEGER,
  result TEXT CHECK (result IN ('accepted', 'unreadable')),
  UNIQUE(delivery, id)
) STRICT;
CREATE INDEX IF NOT EXISTS leases_by_delivery ON leases(delivery, deadline DESC);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  kind TEXT NOT NULL,
  actor TEXT NOT NULL,
  route TEXT REFERENCES routes(id),
  delivery INTEGER REFERENCES deliveries(id),
  details TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS events_by_delivery ON events(delivery, id);
`;

// Version 2 introduces the trust schedule: each configured root has an
// explicit phase, and every collection lease records the root its authority
// was issued under so history keeps its original trust basis.
const MIGRATIONS = [`
CREATE TABLE IF NOT EXISTS trust_roots (
  fingerprint TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  phase TEXT NOT NULL CHECK (phase IN ('active','closing','retired')),
  registered_at INTEGER NOT NULL,
  phased_at INTEGER NOT NULL
) STRICT;

ALTER TABLE leases ADD COLUMN root TEXT REFERENCES trust_roots(fingerprint);
`];

const VERSION = 1 + MIGRATIONS.length;

function transaction(db, kind, work) {
  db.exec(kind);
  try {
    const result = work();
    if (typeof result?.then === 'function') {
      throw new TypeError('Transaction callback must be synchronous');
    }
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch (rollbackError) {
      throw new AggregateError([error, rollbackError], 'Unable to roll back relay state');
    }
    throw error;
  }
}

export function openRepository(filename) {
  const db = new DatabaseSync(filename);
  try {
    db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 3500;');
    let version = db.prepare('PRAGMA user_version').get().user_version;
    if (version < 0 || version > VERSION) {
      throw new Error(`Unsupported relay database version ${version}`);
    }
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
    if (!version) {
      transaction(db, 'BEGIN IMMEDIATE', () => {
        db.exec(SCHEMA + ' PRAGMA user_version = 1;');
      });
      version = 1;
    }
    while (version < VERSION) {
      const migration = MIGRATIONS[version - 1];
      transaction(db, 'BEGIN IMMEDIATE', () => {
        db.exec(migration + ` PRAGMA user_version = ${version + 1};`);
      });
      version += 1;
    }
  } catch (error) {
    db.close();
    throw error;
  }
  const statements = new Map();
  const statement = (sql) => {
    if (!statements.has(sql)) {
      statements.set(sql, db.prepare(sql));
    }
    return statements.get(sql);
  };
  return {
    close: () => db.close(),
    write: (work) => transaction(db, 'BEGIN IMMEDIATE', work),
    read: (work) => transaction(db, 'BEGIN', work),
    get: (sql, ...args) => statement(sql).get(...args),
    all: (sql, ...args) => statement(sql).all(...args),
    run: (sql, ...args) => statement(sql).run(...args),
  };
}
