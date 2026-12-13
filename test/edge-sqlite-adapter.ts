/**
 * Strict Takoform Edge SQLiteDatabase/1.0.0 contract test adapter backed by bun:sqlite.
 * Enforces:
 * - NO `prepare()` method (only `query`, `execute`, `transaction`)
 * - `query()` runs in a rollback-only transaction (writes never persist)
 * - `transaction()` caps at 100 statements and rolls back atomically on any failure
 * - Strict EdgeSqlValue validation (null | finite number | string | base64 blob)
 * - 100 bound-parameter limit and 8 MiB response-size cap
 */
import { Database } from "bun:sqlite";
import type { EdgeSQLiteV1Binding, EdgeSqlValue, SqlRow } from "../src/worker/sqlite";

const MAX_PARAMS = 100;
const MAX_TX_STATEMENTS = 100;
const MAX_RESULT_BYTES = 8 * 1024 * 1024;
const textEncoder = new TextEncoder();

function validateParams(params?: EdgeSqlValue[]): EdgeSqlValue[] {
  if (!params) return [];
  if (params.length > MAX_PARAMS) {
    throw new TypeError(`Too many SQL parameters: ${params.length} > ${MAX_PARAMS}`);
  }
  for (const p of params) {
    if (
      p !== null &&
      typeof p !== "string" &&
      typeof p !== "number" &&
      !(typeof p === "object" && p.encoding === "base64" && typeof p.data === "string")
    ) {
      throw new TypeError(`Invalid EdgeSqlValue: ${typeof p}`);
    }
    if (typeof p === "number" && (!Number.isFinite(p) || Object.is(p, -0))) {
      throw new TypeError("Invalid EdgeSqlValue numeric value");
    }
  }
  return params;
}

function checkOutputBytes(rows: SqlRow[]): void {
  const bytes = textEncoder.encode(JSON.stringify(rows)).byteLength;
  if (bytes > MAX_RESULT_BYTES) {
    const err = new Error(`Edge SQLite output exceeds 8 MiB (${bytes} bytes)`);
    err.name = "sql_error";
    throw err;
  }
}

export function createTestEdgeSQLiteDatabase(schemaSql: string): {
  db: EdgeSQLiteV1Binding;
  raw: Database;
  close: () => void;
} {
  const raw = new Database(":memory:");
  raw.exec("PRAGMA foreign_keys = ON;");
  raw.exec(schemaSql);

  const runSingle = (
    sql: string,
    params?: EdgeSqlValue[],
  ): { rows: SqlRow[]; rowsWritten: number } => {
    const clean = validateParams(params);
    if (/^\s*(?:SELECT|WITH|PRAGMA|EXPLAIN)\b|\bRETURNING\b/iu.test(sql)) {
      const rows = raw.query(sql).all(...(clean as never[])) as SqlRow[];
      checkOutputBytes(rows);
      const isReturning = /\bRETURNING\b/iu.test(sql);
      return { rows, rowsWritten: isReturning ? rows.length : 0 };
    }
    const info = raw.query(sql).run(...(clean as never[]));
    return { rows: [], rowsWritten: info.changes };
  };

  const db: EdgeSQLiteV1Binding = {
    async query(sql: string, params?: EdgeSqlValue[]) {
      // Edge SQLite 1.0.0 spec: query() MUST execute in a rollback-only transaction!
      raw.exec("BEGIN;");
      try {
        const res = runSingle(sql, params);
        raw.exec("ROLLBACK;");
        return { rows: res.rows, rowsWritten: 0 };
      } catch (err) {
        raw.exec("ROLLBACK;");
        throw err;
      }
    },
    async execute(sql: string, params?: EdgeSqlValue[]) {
      raw.exec("BEGIN IMMEDIATE;");
      try {
        const res = runSingle(sql, params);
        raw.exec("COMMIT;");
        return res;
      } catch (err) {
        raw.exec("ROLLBACK;");
        throw err;
      }
    },
    async transaction(statements: { sql: string; params?: EdgeSqlValue[] }[]) {
      if (statements.length < 1 || statements.length > MAX_TX_STATEMENTS) {
        throw new TypeError(`transaction requires 1..${MAX_TX_STATEMENTS} statements`);
      }
      raw.exec("BEGIN IMMEDIATE;");
      try {
        const results: { rows: SqlRow[]; rowsWritten: number }[] = [];
        for (const stmt of statements) {
          results.push(runSingle(stmt.sql, stmt.params));
        }
        raw.exec("COMMIT;");
        return { results };
      } catch (err) {
        raw.exec("ROLLBACK;");
        throw err;
      }
    },
  };

  return { db, raw, close: () => raw.close() };
}
