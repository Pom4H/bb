// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { CardFence } from "./view.js";
const header = "card | Document | Desk | Data\n";
const Original = () => <div>Original</div>;
afterEach(cleanup);
it("renders complete lines during streaming and falls back on invalid input", () => {
  const code = header + "fact | X | <img src=x>\nfact | Y | pending";
  const ui = render(
    <CardFence status="streaming" code={code} Original={Original} />,
  );
  expect(screen.getByText("<img src=x>")).toBeTruthy();
  expect(ui.container.querySelector("img")).toBeNull();
  expect(screen.queryByText("pending")).toBeNull();
  ui.rerender(<CardFence status="closed" code={code} Original={Original} />);
  expect(screen.getByText("pending")).toBeTruthy();
  ui.rerender(<CardFence status="unclosed" code={code} Original={Original} />);
  expect(screen.getByText("Original")).toBeTruthy();
  ui.rerender(
    <CardFence
      status="closed"
      code={header + "script | fake"}
      Original={Original}
    />,
  );
  expect(screen.getByText("Original")).toBeTruthy();
});
it("recomputes the price locally", () => {
  render(
    <CardFence
      status="closed"
      code={header + "cost | A | 1 | 75"}
      Original={Original}
    />,
  );
  fireEvent.change(screen.getByRole("slider"), { target: { value: "25" } });
  expect(screen.getByText("100 ₽")).toBeTruthy();
});
it("keeps checkmarks across filters and clears them for new content", () => {
  const code =
    header + "risk | A | X | high | Read\nrisk | B | Y | medium | Review";
  const ui = render(
    <CardFence status="closed" code={code} Original={Original} />,
  );
  fireEvent.click(screen.getAllByRole("checkbox")[1]);
  fireEvent.click(screen.getByText("Высокий", { selector: "button" }));
  expect(screen.getAllByRole("checkbox")).toHaveLength(1);
  fireEvent.click(screen.getByText("Все"));
  expect(screen.getByRole("checkbox", { checked: true })).toBeTruthy();
  ui.rerender(
    <CardFence
      status="closed"
      code={code.replace("Review", "Edited")}
      Original={Original}
    />,
  );
  expect(screen.queryByRole("checkbox", { checked: true })).toBeNull();
});
it("shows both gross and probability-weighted amounts", () => {
  const code = header + "deal | Client | Offer | 800 | 25 | Call";
  render(<CardFence status="closed" code={code} Original={Original} />);
  expect(screen.getAllByText("800 ₽")).toHaveLength(2);
  fireEvent.click(screen.getByText("Прогноз"));
  expect(screen.getAllByText("200 ₽")).toHaveLength(2);
});
