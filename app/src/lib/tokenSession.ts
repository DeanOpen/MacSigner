// How long an unlocked USB token stays unlocked while unused (settings.json: token_session_minutes,
// enforced by src/ctsign/signing.rs). 0 means "never": the token stays unlocked until the app quits.
import { useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { isTauri } from "../ipc/api";
import { refreshCertificates } from "../queries";

export const TOKEN_SESSION_CHOICES = [5, 15, 30, 60, 0] as const;

export function tokenSessionLabel(minutes: number): string {
  return minutes === 0 ? "Không bao giờ" : `${minutes} phút`;
}

/** The fixed choices, plus the stored value when someone edited settings.json to another one. */
export function tokenSessionOptions(current: number): { value: number; label: string }[] {
  const minutes: number[] = [...TOKEN_SESSION_CHOICES];
  if (!minutes.includes(current)) minutes.splice(minutes.length - 1, 0, current);
  return minutes.map((value) => ({ value, label: tokenSessionLabel(value) }));
}

/**
 * The backend locks idle tokens on a timer and tells us ("token-session-changed"); the PIN
 * requirement shown for each certificate is re-read so the next signing asks for the PIN.
 */
export function useTokenSessionSync() {
  const qc = useQueryClient();
  useEffect(() => {
    if (!isTauri()) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    import("@tauri-apps/api/event").then(({ listen }) =>
      listen("token-session-changed", () => void refreshCertificates(qc)).then((fn) => (disposed ? fn() : (unlisten = fn))),
    );
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [qc]);
}
