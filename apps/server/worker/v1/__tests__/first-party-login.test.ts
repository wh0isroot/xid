// 第一方同级主机：真实 D1 迁移、租户中间件和 WebAuthn 路由，使用隔离的会话与挑战存储。
import { sha256Hex } from '@xid-kit/crypto'
import {
  resolveTenantContext,
  resolveTenantContextByApplicationClientId,
  resolveTenantContextById,
  resolveTenantContextBySessionHash,
} from '@xid-kit/db'
import { Hono } from 'hono'
import { describe, expect, it, type TestContext } from 'vitest'
import { registerPasskeyRoutes } from '../../auth/passkey'
import { publicHostedAuthConfig } from '../../auth/hosted-policy'
import { webAuthnOrigins } from '../../auth/passkey-assertion'
import { earlierPasskeyRpId } from '../../auth/passkey-rp-ids'
import { MockDurableObjectState } from '../../durable-objects/__tests__/mock-do-state'
import { ChallengeStore } from '../../durable-objects/challenge-store'
import { isAppError } from '../../lib/errors'
import type { XidHonoEnv } from '../../lib/types'
import { handlePasskeyChallenge } from '../../me-auth/passkey-signin'
import { tenantMiddleware } from '../../middleware/tenant'
import { registerPublicAssetRoutes } from '../../public-assets'
import {
  envOf,
  makeDb,
  seedUser,
  sessionFor,
  tenantDb,
  TENANT_A,
  TENANT_B,
} from './console-fixtures'

const issuer = 'https://sso.example.test'
const login = 'https://id.example.test'
const old = 'https://default.sso.example.test'
const other = 'https://other.sso.example.test'
const binding = { instanceId: 'inst_1', tenantId: TENANT_A.tenantId, hostname: 'id.example.test' }
const rootBinding = {
  ...binding,
  hostname: new URL(issuer).hostname,
  redirectFrom: binding.hostname,
}
const third = { ...TENANT_B, tenantId: 't_third' }

function request(url: string, init?: RequestInit): Request {
  const headers = new Headers(init?.headers)
  headers.set('host', new URL(url).host)
  return new Request(url, { ...init, headers })
}

async function setup(t: TestContext) {
  const db = makeDb()
  t.onTestFinished(() => db.close())
  const env = envOf(db)
  env.XID_LOGIN_HOST = binding
  const store = new ChallengeStore(new MockDurableObjectState() as unknown as DurableObjectState)
  env.WEBAUTHN_CHALLENGE = {
    idFromName: (name: string) => name,
    get: () => ({ fetch: (url: string, init: RequestInit) => store.fetch(new Request(url, init)) }),
  } as unknown as DurableObjectNamespace
  db.database
    .prepare(
      "INSERT INTO instances(id,name,primary_domain,mode,default_locale,password_policy,session_policy,status,created_at,updated_at) VALUES (?,?,?,'multi_tenant','en','{}','{}','active',?,?)",
    )
    .run(binding.instanceId, 'fixture', new URL(issuer).host, Date.now(), Date.now())
  for (const [tenant, slug] of [
    [TENANT_A, 'default'],
    [TENANT_B, 'other'],
    [third, 'third'],
  ] as const) {
    const ctx = tenantDb(db, tenant)
    await ctx.organizations.insert({
      id: tenant.tenantId,
      tenantId: tenant.tenantId,
      instanceId: binding.instanceId,
      parentOrgId: null,
      slug,
      name: slug,
      privateMetadata: { hostedAuth: { passkey: { enabled: true, allowLogin: true } } },
    })
    await ctx.applications.insert({
      id: 'app_' + slug,
      tenantId: tenant.tenantId,
      name: slug,
      clientId: slug,
      clientSecretHash: await sha256Hex('fixture'),
      redirectUris: ['https://client.example.test/done'],
    })
  }
  const userId = 'user_fixture'
  await seedUser(db, { id: userId, tenant: TENANT_A, email: 'user@example.test' })
  const session = {
    ...sessionFor(userId),
    authenticatedAt: new Date(),
    lastActiveAt: new Date(),
    aal: 2 as const,
  }
  const refreshTokenHash = await sha256Hex('session-fixture')
  await tenantDb(db, TENANT_A).sessions.insert({
    id: session.sessionId,
    tenantId: binding.tenantId,
    userId,
    refreshTokenHash,
    authenticatedAt: session.authenticatedAt,
    lastActiveAt: session.lastActiveAt,
    expiresAt: session.expiresAt,
  })
  const app = new Hono<XidHonoEnv>()
  app.onError((err, c) => {
    if (!isAppError(err)) throw err
    return c.json({ error: err.code }, err.httpStatus)
  })
  app.use('*', async (c, next) => {
    c.set('locale', 'en')
    c.set('session', c.req.path.startsWith('/auth/passkey/register/') ? session : null)
    await next()
  })
  app.use('/auth/*', tenantMiddleware)
  app.post('/auth/passkey/challenge', handlePasskeyChallenge)
  registerPasskeyRoutes(app)
  registerPublicAssetRoutes(app)
  const get = (url: string, init?: RequestInit) => app.request(request(url, init), {}, env)
  const post = (url: string, body: Record<string, string> = {}) =>
    get(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    })
  return { db, env, get, post, refreshTokenHash }
}

describe('first-party login host', () => {
  it('resolves discoverable passkeys at the issuer only for the pinned default tenant', async (t) => {
    const { env, post, get, refreshTokenHash } = await setup(t)
    env.XID_LOGIN_HOST = rootBinding
    const root = await resolveTenantContext(request(issuer), env)
    if (!root.ok) throw Error('expected instance entry')
    expect(root.value.resolution?.unresolvedRoot).toBe(true)
    expect(publicHostedAuthConfig(root.value).passkeyEntry.identifierRequired).toBe(false)
    const resolved = {
      issuer,
      tenantId: binding.tenantId,
      rpId: rootBinding.hostname,
      loginHost: rootBinding.hostname,
    }
    expect(
      await resolveTenantContextByApplicationClientId(request(issuer), env, 'default'),
    ).toMatchObject({ ok: true, value: resolved })
    expect(
      await resolveTenantContextBySessionHash(request(issuer), env, refreshTokenHash),
    ).toMatchObject({ ok: true, value: { tenant: resolved } })
    expect(webAuthnOrigins(root.value, other)).toEqual([issuer])
    for (const body of [{}, { clientId: 'default' }, { organizationId: binding.tenantId }]) {
      const response = await post(issuer + '/auth/passkey/challenge', body)
      expect(response.status).toBe(200)
      const data = await response.json()
      expect(data).toMatchObject({
        organizationId: binding.tenantId,
        challenge: expect.any(String),
        sessionId: expect.any(String),
      })
      expect(data).not.toHaveProperty('ceremony')
    }
    const options = await get(issuer + '/auth/passkey/register/options', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        cookie: '__Host-xid.rt.fixture=session-fixture',
      },
      body: '{}',
    })
    expect(await options.json()).toMatchObject({ rp: { id: rootBinding.hostname } })
    for (const from of [old, login]) {
      const path = '/sign-in?continue=%2Faccount%2Fsecurity'
      expect((await get(from + path)).headers.get('location')).toBe(issuer + path)
      expect((await get(from + '/')).headers.get('location')).toBe(issuer + '/sign-in')
    }
    expect((await resolveTenantContext(request(login), env)).ok).toBe(false)
    expect(
      (await resolveTenantContextByApplicationClientId(request(login), env, 'default')).ok,
    ).toBe(false)
    expect((await resolveTenantContext(request(issuer + ':8443'), env)).ok).toBe(false)
    expect((await resolveTenantContext(request(issuer.replace('https:', 'http:')), env)).ok).toBe(
      false,
    )
  })

  it('keeps other organizations and their application flows on their own RP hosts', async (t) => {
    const { env, post } = await setup(t)
    env.XID_LOGIN_HOST = rootBinding
    for (const [tenant, client] of [
      [TENANT_B, 'other'],
      [third, 'third'],
    ] as const) {
      const own = 'https://' + client + '.sso.example.test'
      const resolved = await resolveTenantContextByApplicationClientId(request(issuer), env, client)
      if (!resolved.ok) throw Error('missing client')
      expect(resolved.value).toMatchObject({
        tenantId: tenant.tenantId,
        issuer,
        rpId: new URL(own).hostname,
      })
      expect(webAuthnOrigins(resolved.value, issuer)).toEqual([own])
      expect(earlierPasskeyRpId(resolved.value)).toBeNull()
      for (const body of [{ clientId: client }, { organizationId: tenant.tenantId }]) {
        const r = await post(issuer + '/auth/passkey/challenge', body)
        expect(await r.json()).toMatchObject({
          organizationId: tenant.tenantId,
          ceremony: { origin: own },
        })
      }
      const direct = await post(own + '/auth/passkey/challenge', {})
      expect(await direct.json()).toMatchObject({
        organizationId: tenant.tenantId,
        challenge: expect.any(String),
      })
    }
  })

  it('requires the instance ID, top-level default ID and default slug to agree', async (t) => {
    const { db, env } = await setup(t)
    for (const pin of [
      { ...rootBinding, tenantId: third.tenantId },
      { ...rootBinding, instanceId: 'wrong' },
    ]) {
      env.XID_LOGIN_HOST = pin
      const r = await resolveTenantContext(request(issuer), env)
      if (!r.ok) throw Error('missing instance entry')
      expect(publicHostedAuthConfig(r.value).passkeyEntry.identifierRequired).toBe(true)
      const target = await resolveTenantContextByApplicationClientId(request(issuer), env, 'third')
      expect(target).toMatchObject({ ok: true, value: { rpId: 'third.sso.example.test' } })
    }
    env.XID_LOGIN_HOST = rootBinding
    db.database.prepare("UPDATE organizations SET slug='renamed' WHERE id=?").run(binding.tenantId)
    db.database.prepare("UPDATE organizations SET slug='default' WHERE id=?").run(third.tenantId)
    const changed = await resolveTenantContext(request(issuer), env)
    if (!changed.ok) throw Error('missing new instance entry')
    expect(publicHostedAuthConfig(changed.value).passkeyEntry.identifierRequired).toBe(true)
    expect(
      await resolveTenantContextByApplicationClientId(request(issuer), env, 'default'),
    ).toMatchObject({ ok: true, value: { rpId: 'renamed.sso.example.test' } })
  })

  it('keeps one issuer and pins the tenant by ID for host, application and session resolution', async (t) => {
    const { env, refreshTokenHash } = await setup(t)
    const root = await resolveTenantContext(request(issuer), env)
    expect(root).toMatchObject({
      ok: true,
      value: { issuer, resolution: { unresolvedRoot: true } },
    })
    const expected = {
      issuer,
      tenantId: binding.tenantId,
      rpId: binding.hostname,
      loginHost: binding.hostname,
    }
    expect(await resolveTenantContext(request(login), env)).toMatchObject({
      ok: true,
      value: { ...expected, hostedAuthOrigin: login },
    })
    expect(await resolveTenantContextById(request(issuer), env, binding.tenantId)).toMatchObject({
      ok: true,
      value: { tenant: expected },
    })
    expect(
      await resolveTenantContextBySessionHash(request(issuer), env, refreshTokenHash),
    ).toMatchObject({ ok: true, value: { tenant: expected } })
    const client = await resolveTenantContextByApplicationClientId(request(issuer), env, 'default')
    expect(client).toMatchObject({ ok: true, value: expected })
    if (!client.ok) throw Error('missing tenant')
    expect(webAuthnOrigins(client.value, issuer)).toEqual([login])
    expect((await resolveTenantContextByApplicationClientId(request(login), env, 'other')).ok).toBe(
      false,
    )
    expect(await resolveTenantContext(request(other), env)).toMatchObject({
      ok: true,
      value: { issuer, tenantId: TENANT_B.tenantId, rpId: new URL(other).host },
    })
  })

  it('issues options only at the registered origin and hands browser sign-in back to the issuer', async (t) => {
    const { post, get } = await setup(t)
    const path = '/auth/passkey/challenge'
    const root = await post(issuer + path, { clientId: 'default' })
    expect(await root.json()).toMatchObject({
      ceremony: { origin: login },
      organizationId: binding.tenantId,
    })
    const direct = await post(login + path, { clientId: 'default' })
    for (const foreign of [{ clientId: 'other' }, { organizationId: TENANT_B.tenantId }]) {
      expect((await post(login + path, foreign)).status).toBe(404)
    }
    const fromRoot = await get(issuer + '/auth/passkey/register/options', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        cookie: '__Host-xid.rt.fixture=session-fixture',
      },
      body: JSON.stringify({ continue: '/account/security' }),
    })
    expect(await fromRoot.json()).toMatchObject({
      handoff: {
        url: expect.stringMatching(
          /^https:\/\/id\.example\.test\/auth\/passkey\/handoff\/prepare\?/,
        ),
      },
    })
    expect(await direct.json()).toMatchObject({
      challenge: expect.any(String),
      organizationId: binding.tenantId,
    })
    const options = await post(login + '/auth/passkey/register/options')
    expect(await options.json()).toMatchObject({
      rp: { id: binding.hostname, name: binding.hostname },
      authenticatorSelection: { userVerification: 'required' },
    })
    const prepare = (origin: string) =>
      get(
        issuer +
          '/auth/passkey/handoff/prepare?' +
          new URLSearchParams({ from: origin, continue: '/account/security' }),
      )
    const ok = await prepare(login)
    expect(ok.headers.get('location')).toMatch(
      /^https:\/\/id\.example\.test\/auth\/passkey\/handoff\/start\?/,
    )
    for (const origin of [
      login + '.evil.test',
      login + ':8888',
      'http://id.example.test',
      'https://other.example.test',
    ]) {
      expect((await prepare(origin)).headers.get('location')).toBe('/sign-in?error=handoff_failed')
    }
    expect((await get(login + '/')).headers.get('location')).toBe(login + '/sign-in')
    expect((await get(old + '/account/security')).headers.get('location')).toBe(
      login + '/account/security',
    )
  })

  it('fails closed if a provider hostname is already reserved by another tenant', async (t) => {
    const { db, env } = await setup(t)
    await tenantDb(db, TENANT_B).customHostnames.insert({
      id: 'ch_other',
      instanceId: binding.instanceId,
      tenantId: TENANT_B.tenantId,
      orgId: TENANT_B.tenantId,
      hostname: binding.hostname,
      trafficCnameTarget: 'provider.example.test',
      status: 'active',
      cloudflareHostnameId: 'cloudflare_fixture',
      hostnameStatus: 'active',
      sslStatus: 'active',
    })
    expect((await resolveTenantContext(request(login), env)).ok).toBe(false)
  })

  it('rejects an unbound, foreign or inactive login host', async (t) => {
    const { db, env } = await setup(t)
    const resolve = (host: string, override: Partial<typeof binding> = {}) =>
      resolveTenantContext(request('https://' + host), {
        ...env,
        XID_LOGIN_HOST: { ...binding, hostname: host, ...override },
      })
    expect((await resolveTenantContext(request(login), { DB: env.DB })).ok).toBe(false)
    expect((await resolve(binding.hostname, { instanceId: 'wrong' })).ok).toBe(false)
    expect((await resolve(binding.hostname, { tenantId: 'unknown' })).ok).toBe(false)
    for (const host of [
      'example.test',
      'id.other.test',
      'other.sso.example.test',
      'bad.id.example.test',
    ]) {
      expect((await resolve(host)).ok).toBe(false)
    }
    expect(
      (
        await resolveTenantContext(
          new Request(login, { headers: { host: new URL(issuer).host } }),
          env,
        )
      ).ok,
    ).toBe(false)
    expect((await resolveTenantContext(request(login + ':8443'), env)).ok).toBe(false)
    db.database
      .prepare("UPDATE organizations SET status='suspended' WHERE id=?")
      .run(binding.tenantId)
    expect((await resolve(binding.hostname)).ok).toBe(false)
  })
})
