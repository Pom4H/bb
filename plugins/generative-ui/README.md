# Generative UI for BB

BB loads this bundled plugin under `bb--generative-ui`. The workspace package follows BB's reserved prefix rule. Disable the plugin to retain ordinary Markdown fences. The React renderer registers only `bb-ui`, leaving other languages alone.

Use the [card format and limits](skills/generative-ui/SKILL.md) in an assistant reply. The UI renders complete lines as they arrive. Malformed or unfinished blocks fall back to the original code view after streaming. The renderer never interprets fields as HTML, scripts, styles, links or tool calls. The source label is supplied by the author and is not authenticated. Only pass data the thread participants may read.

```bb-ui
card | Сделки | Продажи | План отдела
deal | Клиент А | Услуги | 80000 | 75 | Назначить встречу
deal | Клиент Б | Оборудование | 120000 | 50 | Проверить срок
```

```bb-ui
card | Поставка | Проверка | Проект договора
risk | 2.1 | Срок не указан | high | Запросить дату
risk | 3.2 | Требуется оригинал | medium | Уточнить адрес
```

```bb-ui
card | Технические параметры | Подбор | Опросный лист
fact | Материал | Сталь
fact | Количество | 3 шт.
```

Adjust the margin, switch gross/forecast, filter high priorities or check reviewed items. Copy exports the current view as plain text with its source. State belongs to the mounted card and resets on remount or replacement. Values are whole rubles. Totals round once, so independently rounded rows can differ by a ruble. No external writes or live data connectors are included.

## CLI and SDK

Save the following as `card.json`.

```json
{"code":"card | Estimate | Operations | Sheet 3 | 20\ncost | Labour | 2 | 4000"}
```

Run `bb plugin rpc call bb--generative-ui inspect --input-file card.json --json`. A valid card returns its kind, row count and totals (price 10000 here). Unused totals are zero. A syntax error returns `ok: false` and an error. The RPC input schema rejects oversized requests. The same contract is exported from `server.ts` for SDK clients. Use `parseCard(code)` and `totals(card.rows, card.margin)` from `model.ts` for in-process checks.

## Development

From the repository root run `pnpm exec turbo run test typecheck lint prepare:bundled --filter=bb-plugin-bb--generative-ui`. The web renderer uses the experimental BB code fence slot. Recheck streaming, fallback, narrow layouts and copy after host updates.
