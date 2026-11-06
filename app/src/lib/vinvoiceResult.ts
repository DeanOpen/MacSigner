// Shows the result of a vInvoice signing as a toast. The same text goes out as a
// system notification from the backend (src-tauri/src/notify.rs); it holds counts
// and generic reasons only.
import { useEffect } from "react";
import { toast } from "../components/Toasts";
import { isTauri, type VinvoiceResult } from "../ipc/api";

export function showVinvoiceResult(result: VinvoiceResult) {
  if (result.ok) toast.ok(result.body);
  else toast.error(result.body);
}

export function useVinvoiceResults() {
  useEffect(() => {
    if (!isTauri()) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    import("@tauri-apps/api/event").then(({ listen }) =>
      listen<VinvoiceResult>("vinvoice-result", (e) => showVinvoiceResult(e.payload)).then((fn) => (disposed ? fn() : (unlisten = fn))),
    );
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);
}
