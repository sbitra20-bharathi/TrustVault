import 'dotenv/config';
import fs from 'fs/promises';
import path from 'path';
import { Pool } from 'pg';

async function applyAuditTriggers() {
  const pool = new Pool({
    host: process.env.SQL_HOST,
    user: process.env.SQL_ADMIN_USER || process.env.SQL_USER,
    password: process.env.SQL_ADMIN_PASSWORD || process.env.SQL_PASSWORD,
    database: process.env.SQL_DB_NAME,
    connectionTimeoutMillis: 15000,
  });

  try {
    const sqlPath = path.resolve(process.cwd(), 'drizzle/0001_audit_immutability_trigger.sql');
    const sqlContent = await fs.readFile(sqlPath, 'utf8');
    await pool.query(sqlContent);
    console.log('Applied PostgreSQL G5 immutability triggers to public.audit_logs successfully.');
  } finally {
    await pool.end();
  }
}

applyAuditTriggers().catch((err) => {
  console.error('Failed to apply audit triggers:', err);
  process.exit(1);
});
