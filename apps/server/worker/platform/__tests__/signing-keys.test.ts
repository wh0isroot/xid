import { resolveTenantContextByIdInInstance } from '@xid-kit/db'
import { TOKEN_POLICY_BOUNDS } from '@xid-kit/types'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { rotateSigningKeysCheck } from '../../crons/daily'
import { JWKS_CACHE_TTL_SEC } from '../../lib/ttl'
import type { SessionData } from '../../lib/types'
import {
  asUnknown,
  buildApp,
  makeSession,
  stepUpCookieFor,
  TENANT,
  TEST_PEPPER,
} from '../../me/__tests__/harness'
import { seedOrganization, seedUser, SqliteD1 } from '../../me/__tests__/sqlite-d1'
import { registerPlatformSigningKeyRoutes } from '../signing-keys'

vi.mock('../../lib/management-access', () => ({
  requireVerifiedManagementMutation: async () => undefined,
}))

const NOW = Date.UTC(2026, 9, 9, 12)
const HOUR_MS = 60 * 60 * 1000
const BASE = 'https://xid.dev/v1/platform/signing-keys'

type KeyStatus = 'next' | 'active' | 'retiring' | 'retired'

function seedInstance(db: SqliteD1): void {
  db.insert('instances', {
    id: 'inst_1',
    name: 'XID',
    primary_domain: 'xid.dev',
    mode: 'multi_tenant',
    default_locale: 'en',
    data_residency: 'us',
    mfa_policy: 'optional',
    password_policy: '{}',
    session_policy: '{}',
    status: 'active',
    created_at: NOW,
    updated_at: NOW,
  })
}

function seedKey(db: SqliteD1, input: { kid: string; status: KeyStatus; createdAt: number }): void {
  db.insert('instance_signing_keys', {
    id: `sk_${input.kid}`,
    instance_id: 'inst_1',
    kid: input.kid,
    alg: 'ES256',
    public_key_jwk: JSON.stringify({ kty: 'EC', kid: input.kid }),
    private_key_iv: new Uint8Array([1, 2, 3]),
    private_key_ciphertext: new Uint8Array([4, 5, 6]),
    private_key_tag: new Uint8Array([7, 8, 9]),
    kek_version: 1,
    status: input.status,
    activated_at: input.status === 'active' ? input.createdAt : null,
    retire_after: null,
    created_at: input.createdAt,
    updated_at: input.createdAt,
  })
}

function seedInstanceManager(db: SqliteD1, userId: string): void {
  db.insert('manager_assignments', {
    id: `mgr_${userId}`,
    tenant_id: 't_1',
    user_id: userId,
    manager_role: 'instance_manager',
    scope_type: 'instance',
    scope_id: null,
    created_at: NOW,
    updated_at: NOW,
  })
}

function seedTotpFactor(db: SqliteD1, userId: string): void {
  db.insert('mfa_factors', {
    id: `mfa_${userId}`,
    tenant_id: 't_1',
    user_id: userId,
    factor_type: 'totp',
    status: 'active',
    is_default: 1,
    activated_at: NOW,
    created_at: NOW,
    updated_at: NOW,
  })
}

type Harness = {
  db: SqliteD1
  env: Env
  cacheDelete: ReturnType<typeof vi.fn>
  auditSend: ReturnType<typeof vi.fn>
  session: SessionData
}

function harness(options: { manager?: boolean } = {}): Harness {
  const db = new SqliteD1()
  seedInstance(db)
  seedOrganization(db, { id: 't_1', tenantId: 't_1' })
  seedUser(db, { id: 'u_admin', tenantId: 't_1' })
  if (options.manager !== false) seedInstanceManager(db, 'u_admin')
  seedTotpFactor(db, 'u_admin')
  seedKey(db, { kid: 'key_old', status: 'retiring', createdAt: NOW - 200 * 24 * HOUR_MS })
  seedKey(db, { kid: 'key_active', status: 'active', createdAt: NOW - 90 * 24 * HOUR_MS })
  seedKey(db, { kid: 'key_next', status: 'next', createdAt: NOW - 2 * HOUR_MS })
  seedKey(db, { kid: 'key_retired', status: 'retired', createdAt: NOW - 400 * 24 * HOUR_MS })
  const cacheDelete = vi.fn(async () => undefined)
  const auditSend = vi.fn(async () => undefined)
  const env = asUnknown<Env>({
    DB: db.asD1(),
    CACHE: { delete: cacheDelete },
    AUDIT_QUEUE: { send: auditSend },
    PEPPER: TEST_PEPPER,
    KEK: btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))),
  })
  return { db, env, cacheDelete, auditSend, session: makeSession({ userId: 'u_admin' }) }
}

function appFor(session: SessionData) {
  return buildApp({
    register: registerPlatformSigningKeyRoutes,
    session,
    tenant: { ...TENANT, instanceId: 'inst_1' },
  })
}

async function activate(h: Harness, kid: string, withStepUp = true): Promise<Response> {
  const headers: Record<string, string> = withStepUp
    ? { cookie: await stepUpCookieFor(h.session) }
    : {}
  const resolved = await resolveTenantContextByIdInInstance(
    new Request(BASE),
    h.env,
    't_1',
    'inst_1',
  )
  if (!resolved.ok || !('tenant' in resolved.value)) throw new Error('Fixture tenant unavailable')
  const app = buildApp({
    register: registerPlatformSigningKeyRoutes,
    session: h.session,
    tenant: resolved.value.tenant,
  })
  return app.request(`${BASE}/${kid}/activate`, { method: 'POST', headers }, h.env)
}

function statuses(db: SqliteD1): Record<string, unknown> {
  return Object.fromEntries(
    db
      .rows('SELECT kid, status FROM instance_signing_keys')
      .map((row) => [row['kid'], row['status']]),
  )
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(NOW)
})

afterEach(() => {
  vi.useRealTimers()
})

async function publish(h: Harness, body: unknown = { alg: 'RS256' }, withStepUp = true) {
  return appFor(h.session).request(
    BASE,
    {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(withStepUp ? { cookie: await stepUpCookieFor(h.session) } : {}),
      },
      body: JSON.stringify(body),
    },
    h.env,
  )
}

function pendingRsaKid(h: Harness): string {
  const rows = h.db.rows(
    "SELECT kid FROM instance_signing_keys WHERE alg = 'RS256' AND status = 'id_token_next'",
  )
  expect(rows).toHaveLength(1)
  return String(rows[0]?.['kid'])
}

describe('additional ID token signing keys', () => {
  it('requires a manager, fresh step-up and strict server-generated RSA key input', async () => {
    expect((await publish(harness({ manager: false }))).status).toBe(403)
    const h = harness()
    expect((await publish(h, undefined, false)).status).toBe(401)
    for (const body of [
      { alg: 'ES256' },
      { alg: 'PS256' },
      { alg: 'none' },
      { alg: 'RS256', jwk: {} },
      { alg: 'RS256', kid: 'untrusted' },
      { alg: 'RS256', replaceKid: '' },
    ]) {
      expect((await publish(h, body)).status).toBe(422)
    }
    expect((await publish(h, { alg: 'RS256', replaceKid: 'key_active' })).status).toBe(409)
    expect(h.db.rows("SELECT id FROM instance_signing_keys WHERE alg = 'RS256'")).toHaveLength(0)
    expect(h.db.rows('SELECT id FROM platform_audit_outbox')).toHaveLength(0)
  })

  it('cannot manage an instance outside the resolved issuer', async () => {
    const h = harness()
    const app = buildApp({
      register: registerPlatformSigningKeyRoutes,
      session: h.session,
      tenant: { ...TENANT, instanceId: 'other' },
    })
    expect((await app.request(BASE, {}, h.env)).status).toBe(404)
  })

  it('never promotes an undecryptable or mismatched candidate', async () => {
    const h = harness()
    expect((await publish(h)).status).toBe(201)
    const kid = pendingRsaKid(h)
    vi.setSystemTime(NOW + HOUR_MS)
    const other = harness()
    expect((await activate({ ...h, env: { ...h.env, KEK: other.env.KEK } }, kid)).status).toBe(500)
    expect((await publish(other)).status).toBe(201)
    const [row] = other.db.rows(
      "SELECT public_key_jwk FROM instance_signing_keys WHERE status = 'id_token_next'",
    )
    h.db.rows(
      'UPDATE instance_signing_keys SET public_key_jwk = ? WHERE kid = ?',
      String(row?.['public_key_jwk']),
      kid,
    )
    expect((await activate(h, kid)).status).toBe(500)
    expect(statuses(h.db)).toMatchObject({ [kid]: 'id_token_next', key_active: 'active' })
    expect(
      h.db.rows(
        "SELECT id FROM platform_audit_outbox WHERE action = 'platform.signing_key.activated'",
      ),
    ).toHaveLength(0)
  })

  it('publishes one encrypted RSA key, waits for caches and rotates only its own slot', async () => {
    const h = harness()
    const result = await Promise.all([publish(h), publish(h)])
    expect(result.map((r) => r.status).sort()).toEqual([201, 409])
    const kid = pendingRsaKid(h)
    const raw = await result.find((r) => r.status === 201)?.text()
    expect(raw).not.toMatch(/private|ciphertext|iv"|tag"|kek|jwk/i)
    const keys = JSON.parse(raw ?? '{}') as { data: unknown[] }
    expect(keys.data).toContainEqual(
      expect.objectContaining({
        kid,
        alg: 'RS256',
        idTokenOnly: true,
        status: 'next',
        activatableAt: NOW + HOUR_MS,
      }),
    )
    const [stored] = h.db.rows(
      'SELECT length(private_key_iv) iv, length(private_key_tag) tag, length(private_key_ciphertext) len, public_key_jwk FROM instance_signing_keys WHERE kid = ?',
      kid,
    )
    expect(stored).toMatchObject({ iv: 12, tag: 16 })
    expect(Number(stored?.['len'])).toBeGreaterThan(256)
    expect(String(stored?.['public_key_jwk'])).not.toMatch(/"(?:d|p|q|dp|dq|qi|oth)":/)
    expect((await activate(h, kid)).status).toBe(409)
    vi.setSystemTime(NOW + HOUR_MS)
    expect((await activate(h, kid)).status).toBe(200)
    expect(statuses(h.db)).toMatchObject({
      [kid]: 'id_token_active',
      key_active: 'active',
      key_next: 'next',
    })
    expect((await publish(h)).status).toBe(409)
    expect((await publish(h, { alg: 'RS256', replaceKid: 'stale' })).status).toBe(409)
    expect((await publish(h, { alg: 'RS256', replaceKid: kid })).status).toBe(201)
    const replacement = pendingRsaKid(h)
    vi.setSystemTime(NOW + 2 * HOUR_MS)
    expect((await activate(h, replacement)).status).toBe(200)
    expect(statuses(h.db)).toMatchObject({
      [kid]: 'retiring',
      [replacement]: 'id_token_active',
      key_active: 'active',
      key_next: 'next',
    })
    const audits = h.db.rows('SELECT action, payload FROM platform_audit_outbox')
    expect(audits).toHaveLength(4)
    expect(audits.filter((a) => a['action'] === 'platform.signing_key.published')).toHaveLength(2)
    expect(JSON.stringify(audits)).not.toMatch(/private|ciphertext|kek|jwk/i)
    const grace = (TOKEN_POLICY_BOUNDS.accessTokenTtlSec.max + JWKS_CACHE_TTL_SEC) * 1000
    vi.setSystemTime(NOW + 2 * HOUR_MS + grace - 1)
    await rotateSigningKeysCheck(h.env)
    expect(statuses(h.db)[kid]).toBe('retiring')
    vi.setSystemTime(NOW + 2 * HOUR_MS + grace + 1)
    await rotateSigningKeysCheck(h.env)
    expect(statuses(h.db)[kid]).toBe('retired')
    vi.setSystemTime(NOW + 91 * 24 * HOUR_MS)
    await rotateSigningKeysCheck(h.env)
    const staged = pendingRsaKid(h)
    await rotateSigningKeysCheck(h.env)
    expect(pendingRsaKid(h)).toBe(staged)
    expect((await activate(h, 'key_next')).status).toBe(200)
    expect(statuses(h.db)).toMatchObject({
      [replacement]: 'id_token_active',
      [staged]: 'id_token_next',
      key_active: 'retiring',
      key_next: 'active',
    })
  })
})

describe('GET /v1/platform/signing-keys', () => {
  it('lists next, active and retiring keys without private key material', async () => {
    const h = harness()

    const res = await appFor(h.session).request(BASE, undefined, h.env)

    expect(res.status).toBe(200)
    const raw = await res.text()
    expect(raw).not.toMatch(/private|ciphertext|iv"|tag"|kek/i)
    const body = JSON.parse(raw) as {
      data: { kid: string; status: string; activatableAt: number | null }[]
    }
    expect(body.data.map((key) => [key.kid, key.status])).toEqual([
      ['key_next', 'next'],
      ['key_active', 'active'],
      ['key_old', 'retiring'],
    ])
    expect(body.data[0]?.activatableAt).toBe(NOW - 2 * HOUR_MS + JWKS_CACHE_TTL_SEC * 1000)
  })

  it('rejects a session without an instance_manager assignment', async () => {
    const h = harness({ manager: false })

    const res = await appFor(h.session).request(BASE, undefined, h.env)

    expect(res.status).toBe(403)
  })
})

describe('POST /v1/platform/signing-keys/:kid/activate', () => {
  it('rejects a session without an instance_manager assignment', async () => {
    const h = harness({ manager: false })

    const res = await activate(h, 'key_next')

    expect(res.status).toBe(403)
    expect(statuses(h.db)['key_next']).toBe('next')
  })

  it('requires a fresh step-up and leaves the keys untouched without one', async () => {
    const h = harness()

    const res = await activate(h, 'key_next', false)

    expect(res.status).toBe(401)
    expect(((await res.json()) as { code: string }).code).toBe('step_up_required')
    expect(statuses(h.db)).toMatchObject({ key_next: 'next', key_active: 'active' })
    expect(h.db.rows('SELECT id FROM platform_audit_outbox')).toHaveLength(0)
  })

  it('rejects a key whose status is not next', async () => {
    const h = harness()

    const res = await activate(h, 'key_old')

    expect(res.status).toBe(409)
    expect(((await res.json()) as { code: string }).code).toBe('conflict')
    expect(statuses(h.db)).toMatchObject({ key_old: 'retiring', key_active: 'active' })
  })

  it('rejects a next key published less than one JWKS cache TTL ago', async () => {
    const h = harness()
    h.db.rows(
      "UPDATE instance_signing_keys SET created_at = ? WHERE kid = 'key_next'",
      NOW - 30 * 60 * 1000,
    )

    const res = await activate(h, 'key_next')

    expect(res.status).toBe(409)
    expect(statuses(h.db)).toMatchObject({ key_next: 'next', key_active: 'active' })
    expect(h.db.rows('SELECT id FROM platform_audit_outbox')).toHaveLength(0)
  })

  it('returns 404 for an unknown kid and 422 for an oversized one', async () => {
    const h = harness()

    const missing = await activate(h, 'key_missing')
    const oversized = await activate(h, 'k'.repeat(129))

    expect(missing.status).toBe(404)
    expect(oversized.status).toBe(422)
  })

  it('promotes next to active, retires the previous key and records the audit', async () => {
    const h = harness()

    const res = await activate(h, 'key_next')

    expect(res.status).toBe(200)
    const active = h.db.rows(
      "SELECT kid, activated_at FROM instance_signing_keys WHERE status = 'active'",
    )
    expect(active).toEqual([{ kid: 'key_next', activated_at: NOW }])
    const [previous] = h.db.rows(
      "SELECT status, retire_after FROM instance_signing_keys WHERE kid = 'key_active'",
    )
    expect(previous).toEqual({
      status: 'retiring',
      retire_after:
        NOW + TOKEN_POLICY_BOUNDS.accessTokenTtlSec.max * 1000 + JWKS_CACHE_TTL_SEC * 1000,
    })
    const audits = h.db.rows('SELECT action, actor_id, payload FROM platform_audit_outbox')
    expect(audits).toHaveLength(1)
    expect(audits[0]).toMatchObject({
      action: 'platform.signing_key.activated',
      actor_id: 'u_admin',
    })
    expect(JSON.parse(String(audits[0]?.['payload']))).toMatchObject({
      kid: 'key_next',
      previousKid: 'key_active',
    })
    expect(h.auditSend).toHaveBeenCalledTimes(1)
    // JWKS cache entries now track the full public set and expire independently.
    expect(h.cacheDelete).not.toHaveBeenCalled()
  })

  it('rejects a second activation of the same key', async () => {
    const h = harness()
    await activate(h, 'key_next')

    const again = await activate(h, 'key_next')

    expect(again.status).toBe(409)
    expect(h.db.rows("SELECT kid FROM instance_signing_keys WHERE status = 'active'")).toHaveLength(
      1,
    )
    expect(h.db.rows('SELECT id FROM platform_audit_outbox')).toHaveLength(1)
  })
})
