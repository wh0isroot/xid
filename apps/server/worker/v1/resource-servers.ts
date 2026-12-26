import { createTenantDb, schema } from '@xid-kit/db'
import { STANDARD_OIDC_SCOPES } from '@xid-kit/protocol'
import { eq } from 'drizzle-orm'
import { Hono } from 'hono'
import * as v from 'valibot'
import { AppError } from '../lib/errors'
import { createPersistedId } from '../lib/persisted-id'
import type { XidHonoEnv } from '../lib/types'
import { publicHttpsUrlSchema, readJsonBody, validateBody, validateQuery } from '../lib/validate'
import {
  auditActorId,
  emitManagementAuditAsync,
  isApiKeyScopeLexical,
  requireApiKeyOrTopLevelOrgManager,
} from './shared'

const app = new Hono<XidHonoEnv>()
const standardScopes = new Set<string>(STANDARD_OIDC_SCOPES)
const scope = v.pipe(
  v.string(),
  v.maxLength(128),
  v.regex(/^[a-zA-Z0-9][a-zA-Z0-9._:-]*$/u),
  v.check((value) => !standardScopes.has(value) && !isApiKeyScopeLexical(value)),
)

// The token endpoint compares audience strings exactly. Never silently rewrite an identifier.
const audience = v.pipe(
  publicHttpsUrlSchema,
  v.maxLength(2048),
  v.check((value) => {
    if (!URL.canParse(value)) return false
    const url = new URL(value)
    return !/[?#*]/u.test(value) && (value === url.origin || value === url.href)
  }),
)
const lookup = v.strictObject({ audience })
const registration = v.strictObject({
  name: v.pipe(v.string(), v.trim(), v.minLength(1), v.maxLength(200)),
  audience,
  scopes: v.pipe(
    v.array(scope),
    v.minLength(1),
    v.maxLength(64),
    v.check((values) => new Set(values).size === values.length),
  ),
})

function toResponse(row: typeof schema.resourceServers.$inferSelect) {
  return {
    id: row.id,
    name: row.name,
    audience: row.audience,
    scopes: row.scopes,
    access_token_format: row.accessTokenFormat,
    signing_alg: row.signingAlg,
    created_at: row.createdAt,
    updated_at: row.updatedAt,
  }
}

app.get('/', async (c) => {
  await requireApiKeyOrTopLevelOrgManager(c, 'resource_servers:read')
  const query = validateQuery(lookup, c.req.query())
  if (c.req.queries('audience')?.length !== 1) {
    throw new AppError('validation_failed', { httpStatus: 422, meta: { paramName: 'audience' } })
  }
  const db = createTenantDb(c.env.DB, c.get('tenant'))
  const row = await db.resourceServers.findOne(eq(schema.resourceServers.audience, query.audience))
  if (!row) throw new AppError('not_found', { httpStatus: 404 })
  return c.json(toResponse(row))
})

app.post('/', async (c) => {
  const actor = await requireApiKeyOrTopLevelOrgManager(c, 'resource_servers:write')
  const json = await readJsonBody(c)
  if (!json.ok) throw new AppError('validation_failed', { httpStatus: 422 })
  const body = validateBody(registration, json.value)
  const tenant = c.get('tenant')
  const db = createTenantDb(c.env.DB, tenant)
  // The tenant/audience unique index decides concurrent creates. Never replace an existing grant.
  const [row] = await db.resourceServers.insertManyIgnore([
    { id: createPersistedId('resourceServer'), tenantId: tenant.tenantId, ...body },
  ])
  if (!row) {
    throw new AppError('already_exists', { httpStatus: 409, meta: { paramName: 'audience' } })
  }
  emitManagementAuditAsync(c, {
    action: 'resource_server.created',
    actorId: auditActorId(actor),
    orgId: tenant.tenantId,
    targetType: 'resource_server',
    targetId: row.id,
    details: { scopeCount: row.scopes.length },
  })
  return c.json(toResponse(row), 201)
})

export function registerResourceServers(parent: Hono<XidHonoEnv>): void {
  parent.route('/v1/resource-servers', app)
}
