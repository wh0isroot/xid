import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { sharedSignIn } from '../tenant-context'
import { SqliteD1 } from './sqlite-d1'
describe('shared sign-in', () => {
  it('requires an active same-instance project grant and current owner role for the exact recipient', async () => {
    const d = new SqliteD1()
    const dir = fileURLToPath(new URL('../../drizzle/', import.meta.url))
    for (const file of readdirSync(dir)
      .filter((n) => n.endsWith('.sql'))
      .sort())
      d.database.exec(readFileSync(join(dir, file), 'utf8'))
    d.database.exec(`
 INSERT INTO organizations(id,tenant_id,instance_id,slug,name,created_at,updated_at) VALUES ('org_a','org_a','i','a','A',1,1),('org_b','org_b','i','b','B',1,1);
 INSERT INTO projects(id,tenant_id,org_id,name,created_at,updated_at) VALUES ('p','org_a','org_a','P',1,1);
 INSERT INTO applications(id,tenant_id,project_id,client_id,client_type,token_endpoint_auth_method,require_org_context,allowed_scopes,allowed_grant_types,created_at,updated_at) VALUES ('app','org_a','p','client','public','none',1,'["openid"]','["authorization_code"]',1,1);
 INSERT INTO project_grants(id,tenant_id,granted_project_id,granted_by_org_id,granted_to_org_id,created_at,updated_at) VALUES ('g','org_a','p','org_a','org_b',1,1);
 INSERT INTO roles(id,tenant_id,project_id,key,display_name,created_at,updated_at) VALUES ('r','org_a','p','read','Read',1,1);
 INSERT INTO user_grants(id,tenant_id,user_id,project_id,role_id,granted_via_grant_id,created_at,updated_at) VALUES ('u','org_a','member','p','r','g',1,1);`)
    const read = (id = 'member', org = 'org_b', instance = 'i') =>
      sharedSignIn(d as unknown as D1Database, instance, 'shared.org_b.client', org, id)
    expect((await read())?.grant.id).toBe('g')
    expect(await read('other')).toBeNull()
    expect(await read('member', 'org_a')).toBeNull()
    expect(await read('member', 'org_b', 'elsewhere')).toBeNull()
    d.database.exec('UPDATE user_grants SET expires_at=1')
    expect(await read()).toBeNull()
    d.database.exec(
      "UPDATE user_grants SET expires_at=NULL; UPDATE project_grants SET status='revoked'",
    )
    expect(await read()).toBeNull()
    d.close()
  })
})
