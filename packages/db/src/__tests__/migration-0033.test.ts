import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const dir = fileURLToPath(new URL('../../drizzle/', import.meta.url))
const target = '0033_id_token_signing.sql'

function migratedThroughPrevious(): DatabaseSync {
  const db = new DatabaseSync(':memory:')
  for (const file of readdirSync(dir)
    .filter((name) => name.endsWith('.sql') && name < target)
    .sort()) {
    db.exec(readFileSync(join(dir, file), 'utf8'))
  }
  return db
}

function seedKey(db: DatabaseSync, kid: string, alg: string, status: string): void {
  db.prepare(
    `INSERT INTO instance_signing_keys (
       id, instance_id, kid, alg, status, public_key_jwk, private_key_iv, private_key_ciphertext,
       private_key_tag, kek_version, created_at, updated_at
     ) VALUES (?, 'instance', ?, ?, ?, '{}', randomblob(12), randomblob(48), randomblob(16), 1, 1, 1)`,
  ).run(kid, kid, alg, status)
}

describe('0033 ID token signing', () => {
  it('preserves existing records and keeps the default signing slots readable by the previous Worker', () => {
    const db = migratedThroughPrevious()
    try {
      db.exec(`
        INSERT INTO users (id, tenant_id, username, created_at, updated_at)
          VALUES ('account', 'org', 'fixture', 1, 1);
        INSERT INTO memberships (id, tenant_id, org_id, user_id, role, created_at, updated_at)
          VALUES ('member', 'org', 'org', 'account', 'owner', 1, 1);
        INSERT INTO applications (id, tenant_id, client_id, client_secret_hash, project_id, created_at, updated_at)
          VALUES ('app', 'org', 'client', hex(randomblob(32)), 'project', 1, 1);
        INSERT INTO oauth_consents (id, tenant_id, user_id, client_id, granted_scopes, created_at, updated_at)
          VALUES ('grant', 'org', 'account', 'client', '["openid","profile"]', 1, 1);
        INSERT INTO refresh_tokens (id, tenant_id, token_hash, family_id, user_id, client_id, scope, expires_at,
          absolute_expires_at, created_at)
          VALUES ('refresh', 'org', hex(randomblob(32)), 'family', 'account', 'client', 'openid profile', 2, 3, 1);
      `)
      seedKey(db, 'primary', 'ES256', 'active')
      seedKey(db, 'candidate', 'ES256', 'next')
      seedKey(db, 'previous', 'ES256', 'retiring')
      const snapshot = () => ({
        users: db.prepare('SELECT * FROM users').all(),
        owners: db.prepare('SELECT * FROM memberships').all(),
        grants: db.prepare('SELECT * FROM oauth_consents').all(),
        refresh: db.prepare('SELECT * FROM refresh_tokens').all(),
        keys: db
          .prepare(
            "SELECT * FROM instance_signing_keys WHERE status IN ('next','active','retiring') ORDER BY kid",
          )
          .all(),
      })
      const before = snapshot()
      const app = db.prepare('SELECT * FROM applications').get()
      db.exec(readFileSync(join(dir, target), 'utf8'))
      expect(db.prepare('SELECT * FROM applications').get()).toEqual({
        ...(app as Record<string, unknown>),
        id_token_include_preferred_username: 0,
      })
      expect(snapshot()).toEqual(before)
      seedKey(db, 'additional', 'RS256', 'id_token_active')
      seedKey(db, 'replacement', 'RS256', 'id_token_next')
      expect(() => seedKey(db, 'duplicate-a', 'RS256', 'id_token_active')).toThrow(/UNIQUE/)
      expect(() => seedKey(db, 'duplicate-n', 'RS256', 'id_token_next')).toThrow(/UNIQUE/)
      expect(() => seedKey(db, 'duplicate-default', 'ES256', 'next')).toThrow(/UNIQUE/)
      expect(snapshot()).toEqual(before)
      expect(
        db.prepare("SELECT kid FROM instance_signing_keys WHERE status = 'active'").all(),
      ).toEqual([{ kid: 'primary' }])
      expect(db.prepare('PRAGMA integrity_check').get()).toEqual({ integrity_check: 'ok' })
    } finally {
      db.close()
    }
  })
})
