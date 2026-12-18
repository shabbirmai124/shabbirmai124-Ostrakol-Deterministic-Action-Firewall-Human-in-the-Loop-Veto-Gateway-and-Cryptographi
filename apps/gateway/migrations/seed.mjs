import { readFile } from 'node:fs/promises';
import pg from 'pg';
import { createHash } from 'node:crypto';
import { parsePolicyYaml } from '@ostrakol/policy-engine';

const { Client } = pg;
const connectionString = process.env.MIGRATION_DATABASE_URL;
if (!connectionString) throw new Error('MIGRATION_DATABASE_URL is required');
const client = new Client({ connectionString });
await client.connect();
try {
  const source = await readFile(new URL('../../../policies/default.yaml', import.meta.url), 'utf8');
  const policy = parsePolicyYaml(source);
  await client.query('BEGIN');
  await client.query('SELECT pg_advisory_xact_lock(86211078)');
  const active = await client.query('SELECT id FROM policies WHERE active=true LIMIT 1');
  if (active.rows.length === 0) {
    await client.query('INSERT INTO policies(name,version,rules_yaml,content_sha256,active,author_id) VALUES($1,1,$2,$3,true,$4) ON CONFLICT(name,version) DO NOTHING', [policy.name,source,policy.policyHash,'system-seed']);
  }
  await client.query('COMMIT');
} catch (error) {
  await client.query('ROLLBACK');
  throw error;
} finally { await client.end(); }
