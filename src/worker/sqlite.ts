/**
 * Dual-runtime SQLite binding adapter supporting BOTH:
 * 1. Takoform Edge SQLiteDatabase/1.0.0 (`query`, `execute`, `transaction`)
 * 2. Cloudflare D1 (`prepare`, `bind`, `all`, `first`, `run`, `batch`)
 *
 * Normalizes EdgeSqlValue strictly (no undefined/boolean/-0) and routes all
 * write statements (including `... RETURNING`) through `execute()` / `transaction()`.
 */

export type EdgeSqlBlobValue = {
  encoding: "base64";
  data: string;
};

export type EdgeSqlValue = null | number | string | EdgeSqlBlobValue;
export type SqlRow = Record<string, unknown>;

export interface SqlStatement {
  readonly sql: string;
  readonly params?: readonly EdgeSqlValue[];
}

export interface EdgeSQLiteV1Binding {
  query(sql: string, params?: EdgeSqlValue[]): Promise<{ rows: SqlRow[]; rowsWritten: 0 }>;
  execute(sql: string, params?: EdgeSqlValue[]): Promise<{ rows: SqlRow[]; rowsWritten: number }>;
  transaction(
    statements: { sql: string; params?: EdgeSqlValue[] }[],
  ): Promise<{ results: { rows: SqlRow[]; rowsWritten: number }[] }>;
}

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = SqlRow>(column?: string): Promise<T | null>;
  all<T = SqlRow>(): Promise<{ results: T[]; success?: boolean; meta?: { changes?: number } }>;
  run(): Promise<{ results?: unknown[]; success?: boolean; meta?: { changes?: number } }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
  batch?<T = SqlRow>(
    statements: D1PreparedStatementLike[],
  ): Promise<{ results: T[]; success?: boolean; meta?: { changes?: number } }[]>;
}

export type AnySQLiteBinding = EdgeSQLiteV1Binding | D1DatabaseLike;

export interface SqlClient {
  readonly runtime: "edge-v1" | "d1";
  query<T = SqlRow>(sql: string, params?: readonly EdgeSqlValue[]): Promise<T[]>;
  queryFirst<T = SqlRow>(sql: string, params?: readonly EdgeSqlValue[]): Promise<T | null>;
  execute<T = SqlRow>(
    sql: string,
    params?: readonly EdgeSqlValue[],
  ): Promise<{ rows: T[]; rowsWritten: number }>;
  transaction(
    statements: readonly SqlStatement[],
  ): Promise<{ rows: SqlRow[]; rowsWritten: number }[]>;
}

function normalizeParam(value: EdgeSqlValue): EdgeSqlValue {
  if (value === null) return null;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("SQL numeric parameter must be finite");
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (typeof value === "string") return value;
  if (
    typeof value === "object" &&
    value.encoding === "base64" &&
    typeof value.data === "string"
  ) {
    return value;
  }
  throw new TypeError("Unsupported EdgeSqlValue parameter");
}

function normalizeParams(params?: readonly EdgeSqlValue[]): EdgeSqlValue[] {
  if (!params || params.length === 0) return [];
  return params.map(normalizeParam);
}

function isEdgeSQLiteV1(binding: AnySQLiteBinding): binding is EdgeSQLiteV1Binding {
  const b = binding as Partial<EdgeSQLiteV1Binding>;
  return (
    typeof b.query === "function" &&
    typeof b.execute === "function" &&
    typeof b.transaction === "function"
  );
}

export function wrapSqlDb(binding: AnySQLiteBinding): SqlClient {
  if (isEdgeSQLiteV1(binding)) {
    return {
      runtime: "edge-v1",
      async query<T = SqlRow>(sql: string, params?: readonly EdgeSqlValue[]): Promise<T[]> {
        const res = await binding.query(sql, normalizeParams(params));
        return res.rows as T[];
      },
      async queryFirst<T = SqlRow>(
        sql: string,
        params?: readonly EdgeSqlValue[],
      ): Promise<T | null> {
        const res = await binding.query(sql, normalizeParams(params));
        return (res.rows[0] as T | undefined) ?? null;
      },
      async execute<T = SqlRow>(
        sql: string,
        params?: readonly EdgeSqlValue[],
      ): Promise<{ rows: T[]; rowsWritten: number }> {
        const res = await binding.execute(sql, normalizeParams(params));
        return { rows: res.rows as T[], rowsWritten: res.rowsWritten };
      },
      async transaction(
        statements: readonly SqlStatement[],
      ): Promise<{ rows: SqlRow[]; rowsWritten: number }[]> {
        if (statements.length === 0) return [];
        if (statements.length > 100) {
          throw new Error(`Edge SQLite transaction limit exceeded (${statements.length} > 100)`);
        }
        const res = await binding.transaction(
          statements.map((s) => ({ sql: s.sql, params: normalizeParams(s.params) })),
        );
        return res.results;
      },
    };
  }

  // Cloudflare D1 fallback
  const d1 = binding as D1DatabaseLike;
  if (typeof d1.prepare !== "function") {
    throw new TypeError(
      "Invalid SQLite DB binding: expected Takoform Edge SQLiteDatabase/1.0.0 or Cloudflare D1",
    );
  }

  const bindStmt = (sql: string, params?: readonly EdgeSqlValue[]): D1PreparedStatementLike => {
    const clean = normalizeParams(params);
    const stmt = d1.prepare(sql);
    return clean.length > 0 ? stmt.bind(...clean) : stmt;
  };

  return {
    runtime: "d1",
    async query<T = SqlRow>(sql: string, params?: readonly EdgeSqlValue[]): Promise<T[]> {
      const res = await bindStmt(sql, params).all<T>();
      return res.results ?? [];
    },
    async queryFirst<T = SqlRow>(
      sql: string,
      params?: readonly EdgeSqlValue[],
    ): Promise<T | null> {
      return bindStmt(sql, params).first<T>();
    },
    async execute<T = SqlRow>(
      sql: string,
      params?: readonly EdgeSqlValue[],
    ): Promise<{ rows: T[]; rowsWritten: number }> {
      const hasReturning = /\bRETURNING\b/iu.test(sql);
      if (hasReturning) {
        const res = await bindStmt(sql, params).all<T>();
        return {
          rows: res.results ?? [],
          rowsWritten: res.meta?.changes ?? (res.results?.length ?? 0),
        };
      }
      const res = await bindStmt(sql, params).run();
      return { rows: [], rowsWritten: res.meta?.changes ?? 0 };
    },
    async transaction(
      statements: readonly SqlStatement[],
    ): Promise<{ rows: SqlRow[]; rowsWritten: number }[]> {
      if (statements.length === 0) return [];
      const prepared = statements.map((s) => bindStmt(s.sql, s.params));
      if (typeof d1.batch === "function") {
        const results = await d1.batch(prepared);
        return results.map((r) => ({
          rows: (r.results ?? []) as SqlRow[],
          rowsWritten: r.meta?.changes ?? 0,
        }));
      }
      const out: { rows: SqlRow[]; rowsWritten: number }[] = [];
      for (const s of statements) {
        out.push(await this.execute(s.sql, s.params));
      }
      return out;
    },
  };
}
