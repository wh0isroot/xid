import {
  buildJwks,
  generateTenantSigningKey,
  importJwkForVerify,
  loadSigningKey,
} from '@xid-kit/crypto'
import { isIdTokenKeyMaterial } from '@xid-kit/protocol'
import type { SigningAlg, SigningKeyMaterial, TenantContext } from '@xid-kit/types'
import { decodeKek } from '../oidc/shared'
import { createPersistedId } from './persisted-id'

// Public JOSE identifier, separate from the signing key's persisted row ID.
export function newSigningKid(): string {
  return `key_${crypto.randomUUID()}`
}

// Prove that the selected private key matches the instance's published RSA key.
// No token, challenge or signature leaves this Worker.
export async function matchesInstanceRsaKey(
  material: SigningKeyMaterial,
  privateKey: CryptoKey,
): Promise<boolean> {
  if (material.alg !== 'RS256' || !isIdTokenKeyMaterial(material)) return false
  const [jwk] = buildJwks([material]).keys
  if (!jwk) return false
  try {
    const publicKey = await importJwkForVerify(jwk)
    const challenge = crypto.getRandomValues(new Uint8Array(32))
    const algorithm = 'RSASSA-PKCS1-v1_5'
    const signature = await crypto.subtle.sign(algorithm, privateKey, challenge)
    return await crypto.subtle.verify(algorithm, publicKey, signature, challenge)
  } catch {
    return false
  }
}

export async function canActivateIdTokenKey(
  ctx: TenantContext,
  kid: string,
  env: Env,
): Promise<boolean> {
  const material = ctx.signingKeys.keys.find(
    (key) => key.status === 'id_token_next' && key.kid === kid && key.alg === 'RS256',
  )
  if (!material) return false
  const kekRaw = decodeKek(env.KEK)
  try {
    const privateKey = await loadSigningKey(material.encryptedPrivateKey, kekRaw)
    return await matchesInstanceRsaKey(material, privateKey)
  } catch {
    return false
  } finally {
    kekRaw.fill(0)
  }
}

// Both the Instance Manager and the rotation cron generate inside the Worker.
// The caller gets a bound statement, never an exportable private key.
export async function prepareNextSigningKey(
  env: Env,
  input: {
    instanceId: string
    kid: string
    alg: SigningAlg
    status: 'next' | 'id_token_next'
  } & ({ gate: { sql: string; bindings: readonly unknown[] } } | { activeKid: string }),
): Promise<D1PreparedStatement> {
  const kekRaw = decodeKek(env.KEK)
  try {
    const { material } = await generateTenantSigningKey({
      kid: input.kid,
      alg: input.alg,
      status: input.status,
      kekRaw,
      kekVersion: 1,
    })
    const enc = material.encryptedPrivateKey
    const now = Date.now()
    // A cron selection can become stale while generating the key. Recheck the
    // source kid in SQL and let the unique pending slot resolve concurrent runs.
    const gate =
      'gate' in input
        ? input.gate
        : {
            sql: `EXISTS (SELECT 1 FROM instance_signing_keys
                     WHERE instance_id = ? AND alg = ? AND kid = ? AND status = ?)`,
            bindings: [
              input.instanceId,
              input.alg,
              input.activeKid,
              input.status === 'next' ? 'active' : 'id_token_active',
            ],
          }
    const conflict = 'gate' in input ? '' : 'ON CONFLICT DO NOTHING'
    return env.DB.prepare(
      `INSERT INTO instance_signing_keys (
         id, instance_id, kid, alg, public_key_jwk, private_key_iv, private_key_ciphertext,
         private_key_tag, kek_version, created_at, updated_at, status
       ) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE ${gate.sql} ${conflict}`,
    ).bind(
      createPersistedId('signingKey'),
      input.instanceId,
      material.kid,
      material.alg,
      JSON.stringify(material.publicKeyJwk),
      Buffer.from(enc.iv),
      Buffer.from(enc.ciphertext),
      Buffer.from(enc.tag),
      enc.kekVersion,
      now,
      now,
      input.status,
      ...gate.bindings,
    )
  } finally {
    kekRaw.fill(0)
  }
}
