import { describe, expect, it, vi } from "vitest";
import { mock } from "./mock";
import type { Services, Settings } from "./api";
import { serviceBrands } from "../components/ServiceBrand";
import { toast } from "../components/Toasts";
import { showVinvoiceResult } from "../lib/vinvoiceResult";

vi.mock("../components/Toasts", () => ({ toast: { ok: vi.fn(), error: vi.fn(), info: vi.fn() } }));

describe("vInvoice preview contract", () => {
  it("is off by default, on the port the page falls back to, with the site origin only", async () => {
    const settings = await mock<Settings>("get_settings");
    expect(settings.vinvoice).toEqual({
      enabled: false,
      port: 8007,
      port_8004: false,
      origins: ["https://vinvoice.viettel.vn"],
      confirm_mode: "once",
    });
    const services = await mock<Services>("services_status");
    expect(services.vinvoice.running).toBe(false);
  });

  it("starts and stops like the other services", async () => {
    const started = await mock<Services>("set_service", { name: "vinvoice", running: true });
    expect(started.vinvoice.running).toBe(true);
    expect(started.vinvoice.address).toBe("127.0.0.1:8007");
    const stopped = await mock<Services>("set_service", { name: "vinvoice", running: false });
    expect(stopped.vinvoice.running).toBe(false);
  });

  it("uses a text badge, not a vendor logo", () => {
    expect(serviceBrands.vinvoice.name).toBe("vInvoice");
    expect("logo" in serviceBrands.vinvoice).toBe(false);
  });

  it("keeps the confirmation mode when settings are saved", async () => {
    const settings = await mock<Settings>("get_settings");
    expect(settings.vinvoice.confirm_mode).toBe("once");
    const twice: Settings = { ...settings, vinvoice: { ...settings.vinvoice, confirm_mode: "twice" } };
    await mock("save_settings", { settings: twice });
    expect((await mock<Settings>("get_settings")).vinvoice.confirm_mode).toBe("twice");
    await mock("save_settings", { settings });
  });

  it("shows a signing result as a success or failure toast", () => {
    showVinvoiceResult({ ok: true, title: "MacSigner · vInvoice", body: "Đã ký xong 3 hóa đơn" });
    expect(toast.ok).toHaveBeenCalledWith("Đã ký xong 3 hóa đơn");
    showVinvoiceResult({ ok: false, title: "MacSigner · vInvoice", body: "Ký không thành công: yêu cầu bị từ chối hoặc hết thời gian chờ" });
    expect(toast.error).toHaveBeenCalledWith("Ký không thành công: yêu cầu bị từ chối hoặc hết thời gian chờ");
  });
});
