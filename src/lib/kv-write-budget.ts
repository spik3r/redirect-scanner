const DAILY_WRITE_LIMIT = 800;
const DAY_MS = 86_400_000;

export class KvWriteBudget {
  constructor(private readonly state: DurableObjectState) {
    state.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS budget (id INTEGER PRIMARY KEY, day INTEGER NOT NULL, writes INTEGER NOT NULL)",
    );
  }

  fetch(): Response {
    const day = Math.floor(Date.now() / DAY_MS);
    const allowed = this.state.storage.sql.exec(
      `INSERT INTO budget VALUES (1, ?, 1)
       ON CONFLICT(id) DO UPDATE SET
         day = excluded.day,
         writes = CASE WHEN budget.day = excluded.day THEN budget.writes + 1 ELSE 1 END
       WHERE budget.day < excluded.day OR (budget.day = excluded.day AND budget.writes < ?)
       RETURNING writes`,
      day,
      DAILY_WRITE_LIMIT,
    ).toArray().length > 0;

    return new Response(null, { status: allowed ? 204 : 429 });
  }
}

export class KvWriteBudgetError extends Error {}

export async function putCollectorValue(
  env: { OOB?: KVNamespace; KV_WRITE_BUDGET?: DurableObjectNamespace },
  key: string,
  value: string,
  options: KVNamespacePutOptions,
): Promise<void> {
  if (!env.OOB) return;
  if (env.KV_WRITE_BUDGET) {
    const budget = env.KV_WRITE_BUDGET.get(env.KV_WRITE_BUDGET.idFromName("collector"));
    const permit = await budget.fetch("https://budget.internal/reserve", { method: "POST" });
    if (permit.status === 429) throw new KvWriteBudgetError("Daily collector write budget exhausted");
    if (permit.status !== 204) throw new Error("Collector write budget unavailable");
  }
  await env.OOB.put(key, value, options);
}
