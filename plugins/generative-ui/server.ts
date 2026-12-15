import { defineRpcContract, type BbPluginApi } from "@get-bb/plugin-sdk";
import { z } from "zod";
import { parseCard, totals, limit } from "./model.js";

export const contract = defineRpcContract({
  inspect: {
    input: z.object({ code: z.string().max(limit) }).strict(),
    output: z.discriminatedUnion("ok", [
      z.object({ ok: z.literal(false), error: z.string() }).strict(),
      z
        .object({
          ok: z.literal(true),
          kind: z.string(),
          rows: z.number(),
          cost: z.number(),
          price: z.number(),
          profit: z.number(),
          gross: z.number(),
          forecast: z.number(),
        })
        .strict(),
    ]),
  },
});
export default function plugin(bb: BbPluginApi) {
  bb.rpc.register(contract, {
    async inspect({ code }) {
      const result = parseCard(code);
      if (!result.ok) return result;
      const { rows, margin } = result.card;
      return {
        ok: true as const,
        kind: rows[0].kind,
        rows: rows.length,
        ...totals(rows, margin),
      };
    },
  });
}
