import { readFile } from 'node:fs/promises';
import pg from 'pg';

const { Client } = pg;
const connectionString = process.env.MIGRATION_DATABASE_URL;
if (!connectionString) throw new Error('MIGRATION_DATABASE_URL is required');
const client = new Client({ connectionString });
await client.connect();
try {
  await client.query('SELECT pg_advisory_lock(86211077)');
  await client.query('CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())');
  const { rows } = await client.query('SELECT version FROM schema_migrations WHERE version = $1', ['001_init']);
  if (rows.length === 0) {
    const migration = await readFile(new URL('./001_init.sql', import.meta.url), 'utf8');
    await client.query('BEGIN');
    try {
      await client.query(migration);
      await client.query('INSERT INTO schema_migrations(version) VALUES ($1)', ['001_init']);
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    }
  }
  const gatewayPassword = process.env.GATEWAY_DATABASE_PASSWORD;
  if (gatewayPassword) {
    await client.query('SELECT set_config($1,$2,true)', ['ostrakol.gateway_password', gatewayPassword]);
    await client.query(`
      DO $secure$
      BEGIN
        EXECUTE format(
          'ALTER ROLE ostrakol_gateway LOGIN PASSWORD %L',
          current_setting('ostrakol.gateway_password')
        );
      END
      $secure$
    `);
  }
} finally {
  await client.query('SELECT pg_advisory_unlock(86211077)');
  await client.end();
}
