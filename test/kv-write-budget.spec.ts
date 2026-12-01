import { DatabaseSync } from "node:sqlite";
import { expect, it, vi } from "vitest";
import { KvWriteBudget } from "../src/lib/kv-write-budget";

it("persists the shared write cap and resets at midnight UTC", () => {
  const database = new DatabaseSync(":memory:");
  const state = {
    storage: {
      sql: {
        exec(query: string, ...params: number[]) {
          const rows = database.prepare(query).all(...params);
          return { toArray: () => rows };
        },
      },
    },
  } as unknown as DurableObjectState;
  const clock = vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-12-01T23:59:59Z"));
  try {
    const budget = new KvWriteBudget(state);
    for (let write = 0; write < 800; write++) {
      expect(budget.fetch().status).toBe(204);
    }
    expect(new KvWriteBudget(state).fetch().status).toBe(429);

    clock.mockReturnValue(Date.parse("2026-12-02T00:00:00Z"));
    expect(budget.fetch().status).toBe(204);
  } finally {
    clock.mockRestore();
    database.close();
  }
});
