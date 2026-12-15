import { describe, expect, it } from "vitest";
import { parseCard, totals } from "./model.js";
const header = "card | Quote | Operations | Snapshot";
describe("bb-ui", () => {
  it("uses margin on revenue and rounds once", () => {
    const result = parseCard(
      header + " | 25\r\ncost | Part | 2 | 100\r\ncost | Labour | 2 | 20",
    );
    if (!result.ok) throw new Error(result.error);
    expect(totals(result.card.rows, result.card.margin)).toMatchObject({
      cost: 240,
      price: 320,
      profit: 80,
    });
  });
  it("weights each opportunity before rounding", () => {
    const result = parseCard(
      header +
        "\ndeal | A | Item | 11 | 50 | Call\ndeal | B | Item | 7 | 50 | Write",
    );
    if (!result.ok) throw new Error(result.error);
    expect(totals(result.card.rows, 0)).toMatchObject({
      gross: 18,
      forecast: 9,
    });
  });
  it.each([
    "cost | X | -2 | 3",
    "cost | X | 1 | Infinity",
    "action | delete",
    "fact | Missing",
    "deal | A | B | 10 | 101 | Call",
    "risk | A | B | low | Call",
    "fact | A | B\ncost | A | 1 | 1",
    Array(26).fill("fact | A | B").join("\n"),
    "fact | A | " + "x".repeat(12000),
  ])("rejects malformed or oversized cards %#", (body) => {
    expect(parseCard(header + "\n" + body).ok).toBe(false);
  });
  it("disallows 100% margin", () =>
    expect(parseCard(header + " | 100\ncost | A | 1 | 1").ok).toBe(false));
});
