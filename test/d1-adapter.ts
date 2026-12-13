/**
 * Cloudflare D1 compatible test adapter backed by bun:sqlite.
 * Enforces PRAGMA foreign_keys = ON, D1's 100-bound-parameter limit,
 * and transactional D1 batch() semantics.
 */
import { Database } from "bun:sqlite";
import type {
  D1DatabaseLike,
  D1PreparedStatementLike,
  SqlRow,
} from "../src/worker/sqlite";

const MAX_D1_BOUND_PARAMS = 100;

interface InternalD1Stmt extends D1PreparedStatementLike {
  readonly __sql: string;
  readonly __bound: unknown[];
}

export function createTestD1Database(schemaSql: string): {
  db: D1DatabaseLike;
  raw: Database;
  close: () => void;
} {
  const raw = new Database(":memory:");
  raw.exec("PRAGMA foreign_keys = ON;");
  raw.exec(schemaSql);

  const makeStmt = (sql: string, bound: unknown[] = []): InternalD1Stmt => ({
    __sql: sql,
    __bound: bound,
    bind(...values: unknown[]): D1PreparedStatementLike {
      if (values.length > MAX_D1_BOUND_PARAMS) {
        throw new Error(
          `D1_ERROR: too many bound parameters (${values.length} > ${MAX_D1_BOUND_PARAMS})`,
        );
      }
      return makeStmt(sql, values);
    },
    async first<T = SqlRow>(column?: string): Promise<T | null> {
      const row = raw.query(sql).get(...(bound as never[])) as Record<string, unknown> | null;
      if (!row) return null;
      if (column) return (row[column] as T) ?? null;
      return row as T;
    },
    async all<T = SqlRow>(): Promise<{ results: T[]; success: boolean; meta?: { changes?: number } }> {
      const results = raw.query(sql).all(...(bound as never[])) as T[];
      return { results, success: true };
    },
    async run(): Promise<{ results: unknown[]; success: boolean; meta?: { changes?: number } }> {
      const info = raw.query(sql).run(...(bound as never[]));
      return { results: [], success: true, meta: { changes: info.changes } };
    },
  });

  const db: D1DatabaseLike = {
    prepare(query: string): D1PreparedStatementLike {
      return makeStmt(query);
    },
    async batch<T = SqlRow>(
      statements: D1PreparedStatementLike[],
    ): Promise<{ results: T[]; success: boolean; meta?: { changes?: number } }[]> {
      raw.exec("BEGIN IMMEDIATE;");
      try {
        const out: { results: T[]; success: boolean; meta?: { changes?: number } }[] = [];
        for (const s of statements as InternalD1Stmt[]) {
          if (/^\s*(?:SELECT|WITH|PRAGMA)\b|\bRETURNING\b/iu.test(s.__sql)) {
            const results = raw.query(s.__sql).all(...(s.__bound as never[])) as T[];
            out.push({ results, success: true, meta: { changes: results.length } });
          } else {
            const info = raw.query(s.__sql).run(...(s.__bound as never[]));
            out.push({ results: [], success: true, meta: { changes: info.changes } });
          }
        }
        raw.exec("COMMIT;");
        return out;
      } catch (err) {
        raw.exec("ROLLBACK;");
        throw err;
      }
    },
  };

  return { db, raw, close: () => raw.close() };
}
