export type Row =
  | { kind: "cost"; label: string; quantity: number; unit: number }
  | {
      kind: "deal";
      label: string;
      subject: string;
      amount: number;
      probability: number;
      next: string;
    }
  | { kind: "risk"; label: string; detail: string; high: boolean; next: string }
  | { kind: "fact"; label: string; value: string };

export type Card = {
  title: string;
  category: string;
  source: string;
  margin: number;
  rows: Row[];
};
export type Result = { ok: true; card: Card } | { ok: false; error: string };
export const limit = 12000;

function integer(value: string, max: number, min = 0) {
  return (
    /^(0|[1-9]\d*)$/.test(value) && Number(value) >= min && Number(value) <= max
  );
}

function readRow(parts: string[]): Row | null {
  const [kind, label, a, b, c, d] = parts;
  if (
    kind === "cost" &&
    parts.length === 4 &&
    integer(a, 10000, 1) &&
    integer(b, 100000000)
  )
    return { kind, label, quantity: Number(a), unit: Number(b) };
  if (
    kind === "deal" &&
    parts.length === 6 &&
    integer(b, 1000000000000) &&
    integer(c, 100)
  )
    return {
      kind,
      label,
      subject: a,
      amount: Number(b),
      probability: Number(c),
      next: d,
    };
  if (kind === "risk" && parts.length === 5 && (b === "high" || b === "medium"))
    return { kind, label, detail: a, high: b === "high", next: c };
  if (kind === "fact" && parts.length === 3) return { kind, label, value: a };
  return null;
}

export function parseCard(code: string): Result {
  if (code.length > limit) return { ok: false, error: "Card too long" };
  const lines = code.trim().split(/\r?\n/);
  if (lines.length > 25) return { ok: false, error: "Maximum 24 rows" };
  const split = (line: string) => line.split("|").map((v) => v.trim());
  const valid = (fields: string[]) =>
    fields.every(
      (v) =>
        v.length > 0 &&
        v.length <= 160 &&
        !/[\u202A-\u202E\u2066-\u2069]/u.test(v),
    );
  const head = split(lines[0]);
  if (
    !valid(head) ||
    head[0] !== "card" ||
    !(head.length === 4 || (head.length === 5 && integer(head[4], 90)))
  )
    return {
      ok: false,
      error: "Expected card | title | category | source [| margin]",
    };
  const rows: Row[] = [];
  for (const [i, line] of lines.slice(1).entries()) {
    const parts = split(line);
    const row = valid(parts) ? readRow(parts) : null;
    if (
      !row ||
      (rows.length && rows[0].kind !== row.kind) ||
      (row.kind !== "cost" && head.length === 5)
    )
      return { ok: false, error: "Invalid row at line " + (i + 2) };
    rows.push(row);
  }
  if (!rows.length) return { ok: false, error: "Add at least one row" };
  return {
    ok: true,
    card: {
      title: head[1],
      category: head[2],
      source: head[3],
      margin: Number(head[4] ?? 0),
      rows,
    },
  };
}

export function totals(rows: Row[], margin: number) {
  let cost = 0,
    gross = 0,
    weighted = 0;
  for (const row of rows) {
    if (row.kind === "cost") cost += row.quantity * row.unit;
    if (row.kind === "deal") {
      gross += row.amount;
      weighted += row.amount * row.probability;
    }
  }
  const price = Math.round((cost * 100) / (100 - margin));
  return {
    cost,
    price,
    profit: price - cost,
    gross,
    forecast: Math.round(weighted / 100),
  };
}
