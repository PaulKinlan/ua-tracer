// Node-only Cloudflare D1 adapters (local SQLite via `node:sqlite` + remote D1 REST API).
// NEVER import this module from Cloudflare Worker source files (server.ts, storage.ts, etc.).
import { readdirSync, readFileSync } from "node:fs";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";

export interface SqliteD1Database extends D1Database {
  close(): void;
}

function bindValue(v: unknown): SQLInputValue {
  if (v === undefined || v === null) return null;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (typeof v === "string" || typeof v === "number" || typeof v === "bigint") return v;
  if (v instanceof Uint8Array) return v;
  return String(v);
}

function normalizeRow<T>(row: Record<string, unknown>): T {
  return { ...row } as T;
}

function makeMeta(
  changes: number,
  lastRowId: number,
  rowsRead: number,
  durationMs: number,
): D1Meta & Record<string, unknown> {
  return {
    duration: durationMs,
    size_after: 0,
    rows_read: rowsRead,
    rows_written: changes,
    last_row_id: lastRowId,
    changed_db: changes > 0,
    changes,
  };
}

class SqlitePreparedStatement implements D1PreparedStatement {
  readonly #db: DatabaseSync;
  readonly #sql: string;
  readonly #params: SQLInputValue[];

  constructor(db: DatabaseSync, sql: string, params: SQLInputValue[] = []) {
    this.#db = db;
    this.#sql = sql;
    this.#params = params;
  }

  bind(...values: unknown[]): D1PreparedStatement {
    return new SqlitePreparedStatement(this.#db, this.#sql, values.map(bindValue));
  }

  async first<T = unknown>(colName?: string): Promise<T | null> {
    const stmt = this.#db.prepare(this.#sql);
    const row = stmt.get(...this.#params) as Record<string, unknown> | undefined;
    if (!row) return null;
    if (colName !== undefined) {
      return (colName in row ? row[colName] : null) as T | null;
    }
    return normalizeRow<T>(row);
  }

  executeSync<T = Record<string, unknown>>(): D1Result<T> {
    const started = performance.now();
    const stmt = this.#db.prepare(this.#sql);
    const cols = stmt.columns();
    if (cols.length > 0) {
      const rows = stmt.all(...this.#params) as Record<string, unknown>[];
      const results = rows.map((r) => normalizeRow<T>(r));
      return {
        results,
        success: true,
        meta: makeMeta(0, 0, results.length, performance.now() - started),
      };
    }
    const info = stmt.run(...this.#params);
    const changes = Number(info.changes ?? 0);
    const lastRowId = Number(info.lastInsertRowid ?? 0);
    return {
      results: [],
      success: true,
      meta: makeMeta(changes, lastRowId, 0, performance.now() - started),
    };
  }

  async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    return this.executeSync<T>();
  }

  async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    return this.executeSync<T>();
  }

  raw<T = unknown[]>(options: { columnNames: true }): Promise<[string[], ...T[]]>;
  raw<T = unknown[]>(options?: { columnNames?: false }): Promise<T[]>;
  async raw<T = unknown[]>(options?: { columnNames?: boolean }): Promise<T[] | [string[], ...T[]]> {
    const stmt = this.#db.prepare(this.#sql);
    const colNames = stmt.columns().map((c) => c.name);
    const rows = stmt.all(...this.#params) as Record<string, unknown>[];
    const mapped = rows.map((row) => colNames.map((c) => row[c]) as T);
    if (options?.columnNames) {
      return [colNames, ...mapped];
    }
    return mapped;
  }
}

export function createSqliteD1(filename = ":memory:"): SqliteD1Database {
  const sqlite = new DatabaseSync(filename);
  sqlite.exec("PRAGMA foreign_keys = OFF;");
  let closed = false;

  const ensureOpen = () => {
    if (closed) throw new Error("SQLite D1 handle is closed");
  };

  const api: SqliteD1Database = {
    prepare(query: string): D1PreparedStatement {
      ensureOpen();
      return new SqlitePreparedStatement(sqlite, query);
    },
    async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
      ensureOpen();
      const results: D1Result<T>[] = [];
      sqlite.exec("BEGIN IMMEDIATE");
      try {
        for (const stmt of statements) {
          if (stmt instanceof SqlitePreparedStatement) {
            results.push(stmt.executeSync<T>());
          } else {
            results.push(await stmt.all<T>());
          }
        }
        sqlite.exec("COMMIT");
      } catch (err) {
        try {
          sqlite.exec("ROLLBACK");
        } catch {
          // ignore rollback error
        }
        throw err;
      }
      return results;
    },
    async exec(query: string): Promise<D1ExecResult> {
      ensureOpen();
      const started = performance.now();
      sqlite.exec(query);
      return { count: 1, duration: performance.now() - started };
    },
    withSession(): D1DatabaseSession {
      ensureOpen();
      return api as unknown as D1DatabaseSession;
    },
    async dump(): Promise<ArrayBuffer> {
      throw new Error("dump() is not implemented on local SQLite D1 adapter");
    },
    close(): void {
      if (!closed) {
        closed = true;
        sqlite.close();
      }
    },
  };
  return api;
}

const DEFAULT_MIGRATIONS_DIR = new URL("./migrations/", import.meta.url);

export async function applySchema(db: D1Database, schemaSql?: string): Promise<void> {
  if (schemaSql !== undefined) {
    await db.exec(schemaSql);
    return;
  }
  await db.exec("CREATE TABLE IF NOT EXISTS _local_migrations (name TEXT PRIMARY KEY);");
  const files = readdirSync(DEFAULT_MIGRATIONS_DIR)
    .filter((f) => f.endsWith(".sql"))
    .sort();
  for (const file of files) {
    const already = await db
      .prepare("SELECT 1 AS ok FROM _local_migrations WHERE name = ?")
      .bind(file)
      .first<{ ok: number }>();
    if (already) continue;
    const sql = readFileSync(new URL(file, DEFAULT_MIGRATIONS_DIR), "utf8");
    try {
      await db.exec(sql);
    } catch (err) {
      if (!/duplicate column name/i.test(err instanceof Error ? err.message : String(err))) {
        throw err;
      }
      for (const stmt of sql
        .split(";")
        .map((s) => s.trim())
        .filter((s) => s.length > 0)) {
        try {
          await db.exec(`${stmt};`);
        } catch (stmtErr) {
          if (!/duplicate column name/i.test(stmtErr instanceof Error ? stmtErr.message : "")) {
            throw stmtErr;
          }
        }
      }
    }
    await db.prepare("INSERT OR IGNORE INTO _local_migrations (name) VALUES (?)").bind(file).run();
  }
}

export interface RemoteD1Options {
  accountId: string;
  databaseId: string;
  apiToken: string;
  fetchImpl?: typeof fetch;
}

interface D1ApiResponse<T> {
  success: boolean;
  errors?: Array<{ code?: number; message: string }>;
  messages?: Array<{ message: string }>;
  result?: Array<{
    results?: T[];
    success: boolean;
    meta?: D1Meta & Record<string, unknown>;
  }>;
}

class RemotePreparedStatement implements D1PreparedStatement {
  readonly #execFn: <T>(sql: string, params: unknown[]) => Promise<D1Result<T>>;
  readonly #sql: string;
  readonly #params: unknown[];

  constructor(
    execFn: <T>(sql: string, params: unknown[]) => Promise<D1Result<T>>,
    sql: string,
    params: unknown[] = [],
  ) {
    this.#execFn = execFn;
    this.#sql = sql;
    this.#params = params;
  }

  get sql(): string {
    return this.#sql;
  }

  get params(): unknown[] {
    return this.#params;
  }

  bind(...values: unknown[]): D1PreparedStatement {
    const normalized = values.map((v) => {
      if (v === undefined) return null;
      if (typeof v === "boolean") return v ? 1 : 0;
      return v;
    });
    return new RemotePreparedStatement(this.#execFn, this.#sql, normalized);
  }

  async first<T = unknown>(colName?: string): Promise<T | null> {
    const res = await this.#execFn<Record<string, unknown>>(this.#sql, this.#params);
    const row = res.results[0];
    if (!row) return null;
    if (colName !== undefined) return (colName in row ? row[colName] : null) as T | null;
    return row as T;
  }

  run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    return this.#execFn<T>(this.#sql, this.#params);
  }

  all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    return this.#execFn<T>(this.#sql, this.#params);
  }

  raw<T = unknown[]>(options: { columnNames: true }): Promise<[string[], ...T[]]>;
  raw<T = unknown[]>(options?: { columnNames?: false }): Promise<T[]>;
  async raw<T = unknown[]>(options?: { columnNames?: boolean }): Promise<T[] | [string[], ...T[]]> {
    const res = await this.#execFn<Record<string, unknown>>(this.#sql, this.#params);
    const cols = res.results[0] ? Object.keys(res.results[0]) : [];
    const rows = res.results.map((r) => cols.map((c) => r[c]) as unknown as T);
    if (options?.columnNames) {
      return [cols, ...rows];
    }
    return rows;
  }
}

export function createRemoteD1(opts: RemoteD1Options): D1Database {
  const fetchFn = opts.fetchImpl ?? fetch;
  const endpoint = `https://api.cloudflare.com/client/v4/accounts/${opts.accountId}/d1/database/${opts.databaseId}/query`;

  const query = async <T>(sql: string, params: unknown[]): Promise<D1Result<T>> => {
    const res = await fetchFn(endpoint, {
      method: "POST",
      headers: {
        authorization: `Bearer ${opts.apiToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify(params.length > 0 ? { sql, params } : { sql }),
    });
    const text = await res.text();
    let body: D1ApiResponse<T>;
    try {
      body = JSON.parse(text) as D1ApiResponse<T>;
    } catch {
      throw new Error(`D1 API HTTP ${res.status}: non-JSON response (${text.slice(0, 120)})`);
    }
    if (!res.ok || !body.success) {
      const msg = body.errors?.map((e) => e.message).join("; ") || `HTTP ${res.status}`;
      throw new Error(`D1 API error: ${msg}`);
    }
    const first = body.result?.[0];
    if (first && first.success === false) {
      throw new Error("D1 API statement failed");
    }
    return {
      results: first?.results ?? [],
      success: true as const,
      meta: first?.meta ?? makeMeta(0, 0, 0, 0),
    };
  };

  const api: D1Database = {
    prepare(sql: string): D1PreparedStatement {
      return new RemotePreparedStatement(query, sql);
    },
    async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
      const out: D1Result<T>[] = [];
      for (const stmt of statements) {
        out.push(await stmt.all<T>());
      }
      return out;
    },
    async exec(sql: string): Promise<D1ExecResult> {
      const started = performance.now();
      await query(sql, []);
      return { count: 1, duration: performance.now() - started };
    },
    withSession(): D1DatabaseSession {
      return api as unknown as D1DatabaseSession;
    },
    async dump(): Promise<ArrayBuffer> {
      throw new Error("dump() is not supported via remote D1 REST API");
    },
  };
  return api;
}

export interface CliD1Handle {
  db: D1Database;
  close: () => void;
  target: string;
}

export async function openCliD1(argv: string[]): Promise<CliD1Handle> {
  const idx = argv.indexOf("--sqlite");
  if (idx >= 0) {
    const path = argv[idx + 1];
    if (!path) throw new Error("--sqlite needs a file path");
    const sqlite = createSqliteD1(path);
    await applySchema(sqlite);
    return { db: sqlite, close: () => sqlite.close(), target: `sqlite:${path}` };
  }

  const accountId = process.env.CLOUDFLARE_ACCOUNT_ID;
  const databaseId = process.env.CLOUDFLARE_D1_DATABASE_ID;
  const apiToken = process.env.CLOUDFLARE_API_TOKEN;
  if (!accountId || !databaseId || !apiToken) {
    throw new Error(
      "Missing D1 target: pass --sqlite <path> for local SQLite, or set CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_D1_DATABASE_ID, and CLOUDFLARE_API_TOKEN",
    );
  }
  return {
    db: createRemoteD1({ accountId, databaseId, apiToken }),
    close: () => {},
    target: `d1:${databaseId}`,
  };
}
