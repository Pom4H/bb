---
name: generative-ui
description: Render a Russian-language estimate, deal forecast, review checklist or fact sheet inside a BB reply using a bb-ui fence.
---

Use one fenced block with the language `bb-ui` per card. Include only facts already available to the reader. A source label is plain text. Give its real document name or version. Keep assumptions and exclusions in the surrounding prose. Do not claim that a local preview saves changes, approves anything or contacts a customer.

The first line has four fields, plus an optional integer margin percentage (0–90) for costs only. The default margin is zero. Use plain text fields separated by pipes. No empty fields, embedded pipes, markup, blank lines, or thousands separators. Maximum 160 characters per field, 24 rows and 12000 UTF-16 code units per block. Use one row kind for the whole card.

```bb-ui
card | Замена фильтров | Смета | Ведомость 3 | 20
cost | Фильтр | 2 | 4000
cost | Монтаж | 1 | 2000
```

- `cost | item | quantity | unit rubles` uses quantity 1–10000 and integer unit price 0–100000000. Price equals total cost divided by one minus the margin fraction.
- `deal | customer | subject | rubles | probability | next step` uses an integer amount 0–1000000000000 and integer probability 0–100. The forecast sums probability-weighted amounts.
- `risk | clause | condition | high or medium | follow-up` uses the literal token `high` or `medium`. Checkboxes track personal review only.
- `fact | label | value` shows key-value rows. Prefer this for currencies other than RUB, missing probabilities or fractional quantities.

For validation use `bb plugin rpc call bb--generative-ui inspect --input-file card.json --json` with the raw body in the JSON string field `code`. Do not include fence delimiters in that field.
