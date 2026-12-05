import { DatabaseSync } from 'node:sqlite';
import { randomBytes } from 'node:crypto';
import { expect } from '../format.js';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS collections (
  endpoint TEXT NOT NULL,
  credential TEXT NOT NULL,
  delivery INTEGER NOT NULL,
  output TEXT NOT NULL UNIQUE,
  lease TEXT NOT NULL,
  capsule TEXT,
  plaintext TEXT,
  receipt TEXT,
  PRIMARY KEY(endpoint, credential, delivery)
) STRICT;`;

export function openCollectionStore(path) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA busy_timeout = 3500; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
    db.exec(SCHEMA);
  } catch (error) {
    db.close();
    throw error;
  }
  const fetch = db.prepare('SELECT * FROM collections WHERE endpoint = ? AND credential = ? AND delivery = ?');
  const insert = db.prepare(`INSERT INTO collections(endpoint, credential, delivery, output, lease)
    VALUES (?, ?, ?, ?, ?) ON CONFLICT(endpoint, credential, delivery) DO NOTHING`);
  const stage = db.prepare(`UPDATE collections SET capsule = ?, plaintext = ? WHERE endpoint = ? AND
    credential = ? AND delivery = ? AND lease = ? AND (capsule IS NULL OR (capsule = ? AND plaintext = ?))`);
  const replace = db.prepare(`UPDATE collections SET lease = ? WHERE endpoint = ? AND credential = ? AND
    delivery = ? AND lease = ? AND receipt IS NULL`);
  const confirm = db.prepare(`UPDATE collections SET receipt = ? WHERE endpoint = ? AND credential = ? AND
    delivery = ? AND lease = ? AND (receipt IS NULL OR receipt = ?)`);
  return {
    close: () => db.close(),
    operation({ endpoint, peer, delivery, output }) {
      const key = [endpoint, peer, delivery];
      const load = () => fetch.get(...key);
      let row = load();
      if (!row) {
        try {
          insert.run(...key, output, randomBytes(16).toString('hex'));
        } catch (error) {
          if (String(error.message).includes('UNIQUE constraint failed: collections.output')) {
            expect(false, 'output_in_use', 'Output path is reserved by a different collection', 409);
          }
          throw error;
        }
        row = load();
      }
      expect(row.output === output, 'output_changed', 'Keep the same file path when resuming collection', 409);
      return {
        current: load,
        stage(lease, capsule, plaintext) {
          const update = stage.run(capsule, plaintext, ...key, lease, capsule, plaintext);
          expect(update.changes === 1, 'local_conflict',
            'Another collection lease changed or the verified content differs', 409);
        },
        replaceLease(previous) {
          replace.run(randomBytes(16).toString('hex'), ...key, previous);
          return load();
        },
        confirm(lease, receipt) {
          const json = JSON.stringify(receipt);
          const update = confirm.run(json, ...key, lease, json);
          expect(update.changes === 1, 'local_conflict', 'Local collection lease or receipt changed', 409);
        },
      };
    },
  };
}
