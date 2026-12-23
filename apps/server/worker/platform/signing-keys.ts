// /v1/platform/signing-keys:实例签名公钥元数据、额外密钥发布与显式激活。
// 默认密钥和 ID Token 专用密钥独立轮换。发布与激活均需 Instance Manager + step-up。

import { schema } from '@xid-kit/db'
import { SIGNING_KEY_STATUSES, TOKEN_POLICY_BOUNDS } from '@xid-kit/types'
import { and, eq, inArray } from 'drizzle-orm'
import { Hono, type Context } from 'hono'
import * as v from 'valibot'
import { AppError } from '../lib/errors'
import { requireStepUp } from '../lib/step-up'
import { JWKS_CACHE_TTL_SEC } from '../lib/ttl'
import type { XidHonoEnv } from '../lib/types'
import {
  canActivateIdTokenKey,
  newSigningKid,
  prepareNextSigningKey,
} from '../lib/instance-signing-key'
import { readJsonBody, validateBody } from '../lib/validate'
import {
  enqueuePersistedPlatformAudit,
  prepareConditionalPlatformAuditOutboxInsert,
} from './audit-outbox'
import { loadInstance } from './settings'
import { managementDb, requireInstanceManager } from './shared'

const app = new Hono<XidHonoEnv>()

const VISIBLE_STATUSES = ['next', 'active', 'retiring'] as const
type VisibleStatus = (typeof VISIBLE_STATUSES)[number]

const STATUS_ORDER: Record<VisibleStatus, number> = { next: 0, active: 1, retiring: 2 }

const JWKS_CACHE_TTL_MS = JWKS_CACHE_TTL_SEC * 1000

// 旧 active key 要能验证它签出的最长寿命 token,外加 RP 刷新 JWKS 缓存的窗口。
const RETIRING_GRACE_MS = TOKEN_POLICY_BOUNDS.accessTokenTtlSec.max * 1000 + JWKS_CACHE_TTL_MS

const kidSchema = v.pipe(v.string(), v.minLength(1), v.maxLength(128))

const publishSchema = v.strictObject({
  alg: v.literal('RS256'),
  replaceKid: v.optional(kidSchema),
})

export type PlatformSigningKey = {
  idTokenOnly: boolean
  kid: string
  alg: string
  status: VisibleStatus
  createdAt: number
  activatedAt: number | null
  retireAfter: number | null
  activatableAt: number | null
}

type SigningKeyRow = {
  kid: string
  alg: string
  status: string
  createdAt: Date
  activatedAt: Date | null
  retireAfter: Date | null
}

function isVisibleStatus(status: string): status is VisibleStatus {
  return (VISIBLE_STATUSES as readonly string[]).includes(status)
}

function toResponse(row: SigningKeyRow): PlatformSigningKey[] {
  const status =
    row.status === 'id_token_next'
      ? 'next'
      : row.status === 'id_token_active'
        ? 'active'
        : row.status
  if (!isVisibleStatus(status)) return []
  const createdAt = row.createdAt.getTime()
  return [
    {
      kid: row.kid,
      alg: row.alg,
      status,
      idTokenOnly: row.status === 'id_token_active' || row.status === 'id_token_next',
      createdAt,
      activatedAt: row.activatedAt?.getTime() ?? null,
      retireAfter: row.retireAfter?.getTime() ?? null,
      activatableAt: status === 'next' ? createdAt + JWKS_CACHE_TTL_MS : null,
    },
  ]
}

// 只投影公钥元数据列;私钥密文三元组绝不进入这个模块的查询结果。
async function loadVisibleKeys(env: Env, instanceId: string): Promise<PlatformSigningKey[]> {
  const rows: SigningKeyRow[] = await managementDb(env)
    .select({
      kid: schema.instanceSigningKeys.kid,
      alg: schema.instanceSigningKeys.alg,
      status: schema.instanceSigningKeys.status,
      createdAt: schema.instanceSigningKeys.createdAt,
      activatedAt: schema.instanceSigningKeys.activatedAt,
      retireAfter: schema.instanceSigningKeys.retireAfter,
    })
    .from(schema.instanceSigningKeys)
    .where(
      and(
        eq(schema.instanceSigningKeys.instanceId, instanceId),
        inArray(schema.instanceSigningKeys.status, [...SIGNING_KEY_STATUSES]),
      ),
    )
  return rows
    .flatMap(toResponse)
    .sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status] || b.createdAt - a.createdAt)
}

async function signingInstance(c: Context<XidHonoEnv>) {
  const instance = await loadInstance(c.env)
  const { instanceId } = c.get('tenant')
  if (instance.id !== instanceId) throw new AppError('not_found', { httpStatus: 404 })
  return instance
}

app.get('/', async (c) => {
  await requireInstanceManager(c)
  const instance = await signingInstance(c)
  return c.json({ data: await loadVisibleKeys(c.env, instance.id) })
})

// Only prepare a replacement if the caller explicitly names the current RSA kid.
// The same gate protects the outbox and key insert against concurrent publication.
app.post('/', async (c) => {
  const session = await requireInstanceManager(c)
  await requireStepUp(c, c.get('tenant'), session)
  const json = await readJsonBody(c)
  if (!json.ok) throw new AppError('validation_failed', { httpStatus: 422 })
  const { alg, replaceKid } = validateBody(publishSchema, json.value)
  const { id: instanceId } = await signingInstance(c)
  const kid = newSigningKid()
  const audit = prepareConditionalPlatformAuditOutboxInsert(
    c.env,
    {
      tenantId: 'platform',
      action: 'platform.signing_key.published',
      actorId: session.userId,
      payload: { targetType: 'instance_signing_key', targetId: kid, instanceId, kid, alg },
    },
    {
      sql: `EXISTS (SELECT 1 FROM instance_signing_keys
                      WHERE instance_id = ? AND status = 'active' AND alg = 'ES256')
        AND NOT EXISTS (SELECT 1 FROM instance_signing_keys
                         WHERE instance_id = ? AND alg = ? AND status IN ('active', 'next', 'id_token_next'))
        AND COALESCE((SELECT kid FROM instance_signing_keys
                       WHERE instance_id = ? AND alg = ? AND status = 'id_token_active'), '') = ?`,
      bindings: [instanceId, instanceId, alg, instanceId, alg, replaceKid ?? ''],
    },
  )
  const insert = await prepareNextSigningKey(c.env, {
    instanceId,
    kid,
    alg,
    status: 'id_token_next',
    gate: audit.mutationGate,
  })
  const [logged, published] = await c.env.DB.batch([audit.statement, insert])
  if (logged?.meta.changes !== published?.meta.changes) {
    throw new AppError('internal_error', { httpStatus: 500 })
  }
  if (published?.meta.changes !== 1) throw new AppError('conflict', { httpStatus: 409 })
  await enqueuePersistedPlatformAudit(c.env, audit)
  return c.json({ data: await loadVisibleKeys(c.env, instanceId) }, 201)
})

app.post('/:kid/activate', async (c) => {
  const session = await requireInstanceManager(c)
  await requireStepUp(c, c.get('tenant'), session)
  const parsedKid = v.safeParse(kidSchema, c.req.param('kid'))
  if (!parsedKid.success) {
    throw new AppError('validation_failed', { httpStatus: 422, meta: { paramName: 'kid' } })
  }
  const kid = parsedKid.output
  const instance = await signingInstance(c)
  const keys = await loadVisibleKeys(c.env, instance.id)
  const target = keys.find((key) => key.kid === kid)
  if (!target) throw new AppError('not_found', { httpStatus: 404 })
  const now = Date.now()
  if (target.status !== 'next' || target.createdAt + JWKS_CACHE_TTL_MS > now) {
    throw new AppError('conflict', { httpStatus: 409 })
  }
  const previous = keys.find(
    (key) =>
      key.status === 'active' && key.idTokenOnly === target.idTokenOnly && key.alg === target.alg,
  )
  if (target.idTokenOnly ? target.alg !== 'RS256' : !previous) {
    throw new AppError('conflict', { httpStatus: 409 })
  }
  if (target.idTokenOnly && !(await canActivateIdTokenKey(c.get('tenant'), kid, c.env))) {
    throw new AppError('server_error', { httpStatus: 500 })
  }
  const active = target.idTokenOnly ? 'id_token_active' : 'active'
  const next = target.idTokenOnly ? 'id_token_next' : 'next'

  const audit = prepareConditionalPlatformAuditOutboxInsert(
    c.env,
    {
      tenantId: 'platform',
      action: 'platform.signing_key.activated',
      actorId: session.userId,
      payload: {
        targetType: 'instance_signing_key',
        targetId: kid,
        instanceId: instance.id,
        kid,
        alg: target.alg,
        previousKid: previous?.kid ?? null,
      },
    },
    {
      sql: `EXISTS (
        SELECT 1 FROM instance_signing_keys
         WHERE instance_id = ? AND kid = ? AND alg = ? AND status = ? AND created_at <= ?
      )`,
      bindings: [instance.id, kid, target.alg, next, now - JWKS_CACHE_TTL_MS],
    },
    now,
  )
  const [auditResult, , activation] = await c.env.DB.batch([
    audit.statement,
    c.env.DB.prepare(
      `UPDATE instance_signing_keys
          SET status = 'retiring', retire_after = ?, updated_at = ?
        WHERE instance_id = ? AND alg = ? AND status = ? AND kid = ? AND ${audit.mutationGate.sql}`,
    ).bind(
      now + RETIRING_GRACE_MS,
      now,
      instance.id,
      target.alg,
      active,
      previous?.kid ?? null,
      ...audit.mutationGate.bindings,
    ),
    c.env.DB.prepare(
      `UPDATE instance_signing_keys
          SET status = ?, activated_at = ?, retire_after = NULL, updated_at = ?
        WHERE instance_id = ? AND kid = ? AND alg = ? AND status = ? AND ${audit.mutationGate.sql}`,
    ).bind(active, now, now, instance.id, kid, target.alg, next, ...audit.mutationGate.bindings),
  ])
  const auditPersisted = auditResult?.meta.changes === 1
  const activated = activation?.meta.changes === 1
  if (auditPersisted !== activated) throw new AppError('internal_error', { httpStatus: 500 })
  if (!activated) throw new AppError('conflict', { httpStatus: 409 })

  await enqueuePersistedPlatformAudit(c.env, audit)
  return c.json({ data: await loadVisibleKeys(c.env, instance.id) })
})

export function registerPlatformSigningKeyRoutes(honoApp: Hono<XidHonoEnv>): void {
  honoApp.route('/v1/platform/signing-keys', app)
}
