import { useState, type ComponentType } from "react";
import { parseCard, totals, type Card } from "./model.js";

const format = new Intl.NumberFormat("ru-RU");
const money = (n: number) => format.format(n) + " ₽";
const colors = ["#4077e8", "#15a48c", "#9770d8", "#eba23b"];
const paint = (i: number) => colors[i % colors.length];

function Panel({
  card,
  live,
  Original,
}: {
  card: Card;
  live: boolean;
  Original: ComponentType;
}) {
  const [margin, setMargin] = useState(card.margin);
  const [weighted, setWeighted] = useState(false);
  const [highOnly, setHighOnly] = useState(false);
  const [checked, setChecked] = useState<number[]>([]);
  const [source, setSource] = useState(false);
  const [copied, setCopied] = useState("");
  const { title, category, rows } = card;
  const kind = rows[0].kind;
  const { cost, price, profit, gross, forecast } = totals(rows, margin);
  const high = rows.filter((r) => r.kind === "risk" && r.high).length;
  const summary =
    kind === "cost"
      ? ["Цена предложения", money(price)]
      : kind === "deal"
        ? [
            weighted ? "Взвешенный прогноз" : "Объём сделок",
            money(weighted ? forecast : gross),
          ]
        : ["Высокий приоритет", String(high) + " из " + rows.length];

  function report() {
    const items = rows.flatMap((r, i) => {
      if (r.kind === "cost")
        return [
          r.label +
            " · " +
            r.quantity +
            " × " +
            money(r.unit) +
            " = " +
            money(r.quantity * r.unit),
        ];
      if (r.kind === "deal")
        return [
          r.label +
            " · " +
            r.subject +
            " · " +
            money(r.amount) +
            " × " +
            r.probability +
            "% · " +
            r.next,
        ];
      if (r.kind === "fact") return [r.label + " · " + r.value];
      if (highOnly && !r.high) return [];
      return [
        (checked.includes(i) ? "[x] " : "[ ] ") +
          r.label +
          " · " +
          r.detail +
          " · " +
          r.next,
      ];
    });
    return [
      title,
      ...(kind === "fact" ? [] : [summary.join(" · ")]),
      ...(kind === "cost"
        ? ["Маржа " + margin + "% · Себестоимость " + money(cost)]
        : []),
      ...items,
      card.source,
    ].join("\n");
  }
  async function copy() {
    try {
      await navigator.clipboard.writeText(report());
      setCopied("Скопировано");
    } catch {
      setCopied("Нет доступа к буферу");
    }
  }
  const mode =
    kind === "cost"
      ? "Калькуляция"
      : kind === "deal"
        ? "Продажи"
        : kind === "risk"
          ? "Проверка"
          : "Сводка";
  return (
    <section
      className="bgu"
      aria-label={title}
      aria-busy={live}
      onChange={() => setCopied("")}
    >
      <header>
        <span className="bgu-mark">
          <svg
            viewBox="0 0 24 24"
            width="17"
            height="17"
            stroke="currentColor"
            strokeWidth="1.8"
            fill="none"
            aria-hidden="true"
          >
            <path d="m3 7 9-4 9 4-9 4zM3 12l9 4 9-4M3 17l9 4 9-4" />
          </svg>
        </span>
        <span>{category}</span>
        <span className="bgu-spacer">/</span>
        <span className="bgu-mode">{mode}</span>
        <button
          className="bgu-right"
          aria-expanded={source}
          onClick={() => setSource(!source)}
        >
          {source ? "Карточка" : "‹/› Код"}
        </button>
      </header>
      {source ? (
        <Original />
      ) : (
        <>
          <div className="bgu-title">{title}</div>
          {kind !== "fact" && (
            <div className="bgu-hero">
              <div>
                <small>{summary[0]}</small>
                <strong>{summary[1]}</strong>
              </div>
              {kind === "cost" && (
                <div className="bgu-adjust">
                  <label>
                    Маржа <b>{margin}%</b>
                    <input
                      type="range"
                      min="0"
                      max="90"
                      value={margin}
                      disabled={live}
                      onChange={(e) => setMargin(Number(e.target.value))}
                    />
                  </label>
                </div>
              )}
              {(kind === "deal" || kind === "risk") && (
                <div className="bgu-switch">
                  {(kind === "deal"
                    ? ["Сумма", "Прогноз"]
                    : ["Все", "Высокий"]
                  ).map((label, i) => (
                    <button
                      key={label}
                      aria-pressed={
                        (kind === "deal" ? weighted : highOnly) === (i === 1)
                      }
                      onClick={() => {
                        setCopied("");
                        if (kind === "deal") setWeighted(i === 1);
                        else setHighOnly(i === 1);
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
          {kind === "cost" && (
            <>
              <div className="bgu-bar">
                {rows.map(
                  (r, i) =>
                    r.kind === "cost" && (
                      <span
                        key={i}
                        style={{
                          width:
                            (cost ? ((r.quantity * r.unit) / cost) * 100 : 0) +
                            "%",
                          background: paint(i),
                        }}
                      />
                    ),
                )}
              </div>
              <div className="bgu-line">
                <small>
                  Себестоимость <b>{money(cost)}</b>
                </small>
                <small>
                  Валовая прибыль <b>{money(profit)}</b>
                </small>
              </div>
            </>
          )}
          {kind === "risk" && (
            <small>
              Личный чек-лист · Проверено {checked.length} из {rows.length}
            </small>
          )}
          <div className="bgu-rows">
            {rows.map((r, i) => {
              if (r.kind === "cost")
                return (
                  <div className="bgu-row" key={i}>
                    <span
                      className="bgu-dot"
                      style={{ background: paint(i) }}
                    />
                    <span>{r.label}</span>
                    <small className="bgu-right">
                      {r.quantity} × {format.format(r.unit)}
                    </small>
                    <b className="bgu-value">{money(r.unit * r.quantity)}</b>
                  </div>
                );
              if (r.kind === "deal")
                return (
                  <div className="bgu-entry" key={i}>
                    <div className="bgu-line">
                      <b>{r.label}</b>
                      <b>
                        {money(
                          weighted
                            ? Math.round((r.amount * r.probability) / 100)
                            : r.amount,
                        )}
                      </b>
                    </div>
                    <div className="bgu-line">
                      <small>{r.subject}</small>
                      <span className="bgu-prob">
                        <span>
                          <span
                            style={{
                              width: r.probability + "%",
                              background: paint(i),
                            }}
                          />
                        </span>
                        {r.probability}%
                      </span>
                    </div>
                    <div className="bgu-next">→　{r.next}</div>
                  </div>
                );
              if (r.kind === "risk")
                return highOnly && !r.high ? null : (
                  <label key={i} className="bgu-entry bgu-risk">
                    <input
                      type="checkbox"
                      checked={checked.includes(i)}
                      disabled={live}
                      onChange={(e) =>
                        setChecked(
                          e.target.checked
                            ? [...checked, i]
                            : checked.filter((v) => v !== i),
                        )
                      }
                    />
                    <span>
                      <b>{r.label}</b>
                      <small>{r.detail}</small>
                      <span className="bgu-next">→　{r.next}</span>
                    </span>
                    <span className="bgu-tag" data-high={r.high}>
                      {r.high ? "Высокий" : "Средний"}
                    </span>
                  </label>
                );
              return (
                <div key={i} className="bgu-row">
                  <small>{r.label}</small>
                  <b className="bgu-right">{r.value}</b>
                </div>
              );
            })}
          </div>
          {kind === "risk" && highOnly && high === 0 && (
            <small>Нет пунктов высокого приоритета</small>
          )}
          <footer>
            <small>{card.source}</small>
            <button onClick={copy} disabled={live}>
              {live ? "Формируется…" : copied || "Копировать сводку"}
            </button>
          </footer>
        </>
      )}
    </section>
  );
}

export function CardFence({
  status,
  code,
  Original,
}: {
  status: "streaming" | "closed" | "unclosed";
  code: string;
  Original: ComponentType;
}) {
  if (status === "unclosed") return <Original />;
  const live = status === "streaming";
  const result = parseCard(
    live ? code.slice(0, code.lastIndexOf("\n") + 1) : code,
  );
  if (!result.ok)
    return live ? (
      <span role="status">Формируется карточка…</span>
    ) : (
      <Original />
    );
  return (
    <Panel
      key={live ? "preview" : code}
      card={result.card}
      live={live}
      Original={Original}
    />
  );
}
