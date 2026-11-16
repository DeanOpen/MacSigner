import { describe, expect, it } from "vitest";
import { tokenSessionLabel, tokenSessionOptions } from "./tokenSession";

describe("token session choices", () => {
  it("offers 5, 15, 30, 60 minutes and never", () => {
    expect(tokenSessionOptions(30)).toEqual([
      { value: 5, label: "5 phút" },
      { value: 15, label: "15 phút" },
      { value: 30, label: "30 phút" },
      { value: 60, label: "60 phút" },
      { value: 0, label: "Không bao giờ" },
    ]);
  });

  it("labels zero as never", () => {
    expect(tokenSessionLabel(0)).toBe("Không bao giờ");
    expect(tokenSessionLabel(15)).toBe("15 phút");
  });

  it("keeps a hand-edited value selectable, before 'never'", () => {
    const options = tokenSessionOptions(45);
    expect(options.map((o) => o.value)).toEqual([5, 15, 30, 60, 45, 0]);
    expect(options.find((o) => o.value === 45)?.label).toBe("45 phút");
  });
});
