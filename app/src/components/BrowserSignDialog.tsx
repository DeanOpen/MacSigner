// Approval prompt for signing requests from the e-tax portal (ESIGN WebSocket),
// sent by src-tauri/src/bridge.rs. Nothing is signed until the user picks a
// certificate here and presses "Ký"; closing or "Từ chối" declines.
import { Button } from "@heroui/react";
import { PenLine } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, isTauri, type BrowserSignPrompt } from "../ipc/api";
import { formatDate } from "./CertCard";
import { Dialog } from "./ui/Dialog";
import { SecretInput, SelectField } from "./ui/Fields";

const commandLabels: Record<string, string> = {
  CER_001: "Ký xác thực chứng thư",
  ONLINE_XML_CER_001: "Ký tờ khai trực tuyến",
  ONLINE_SUBMIT_SIGNING_001: "Ký nộp hồ sơ trực tuyến",
  NTDT_CER_001: "Ký giấy nộp tiền điện tử",
  NTDT_CER_002: "Ký đăng ký dịch vụ thuế điện tử",
  CTSIGN_SIGNXML: "Ký hồ sơ XML",
  CTSIGN_SIGNPDF: "Ký tệp PDF",
  CTSIGN_SIGNHASH: "Ký giá trị băm",
  VINVOICE_GETCERT: "Chọn chứng thư để dùng với hóa đơn (không ký)",
  VINVOICE_SIGN: "Ký dữ liệu hóa đơn",
  VINVOICE_SIGN_INVOICES: "Ký và phát hành hóa đơn",
};

export function BrowserSignDialog() {
  const [prompt, setPrompt] = useState<BrowserSignPrompt | null>(null);
  const [certId, setCertId] = useState("");
  const [pin, setPin] = useState("");
  const [busy, setBusy] = useState(false);
  // When the current prompt appeared: a modal close that arrives within moments of it (e.g. the previous
  // prompt's dialog closing while this one opens) is not a decision by the user and must not decline.
  const shownAt = useRef(0);
  // Id of the prompt on screen, so a re-sync never resets the form of a prompt the user is filling in.
  const shownId = useRef<number | null>(null);

  useEffect(() => {
    if (!isTauri()) return;
    let disposed = false;
    const unlisten: (() => void)[] = [];
    const show = (p: BrowserSignPrompt | null) => {
      if (disposed || !p) return;
      shownAt.current = Date.now();
      shownId.current = p.id;
      setPrompt(p);
      setCertId(p.certificates[0]?.id ?? "");
      setPin("");
      setBusy(false);
    };
    api.esignPending().then(show);
    // A window hidden behind the browser may not have rendered the prompt: ask again when it comes back.
    const resync = () => {
      if (document.visibilityState === "visible") api.esignPending().then((p) => p && p.id !== shownId.current && show(p));
    };
    window.addEventListener("focus", resync);
    document.addEventListener("visibilitychange", resync);
    import("@tauri-apps/api/event").then(({ listen }) => {
      listen<BrowserSignPrompt>("esign-sign-request", (e) => show(e.payload)).then((fn) => (disposed ? fn() : unlisten.push(fn)));
      listen<number>("esign-sign-closed", (e) => {
        if (shownId.current === e.payload) shownId.current = null;
        setPrompt((p) => (p?.id === e.payload ? null : p));
      }).then((fn) =>
        disposed ? fn() : unlisten.push(fn),
      );
    });
    return () => {
      disposed = true;
      window.removeEventListener("focus", resync);
      document.removeEventListener("visibilitychange", resync);
      unlisten.forEach((fn) => fn());
    };
  }, []);

  if (!prompt) return null;
  const cert = prompt.certificates.find((c) => c.id === certId);
  const needsPin = !!cert?.needsPin && !prompt.pinProvided;

  const answer = (sign: boolean) => {
    setBusy(true);
    const id = prompt.id;
    // The PIN goes straight to the signing request and is cleared here.
    api.esignAnswer(id, sign ? certId : null, sign && pin ? pin : null).finally(() => {
      setPin("");
      if (shownId.current === id) shownId.current = null;
      setPrompt((p) => (p?.id === id ? null : p));
    });
  };

  const label = commandLabels[prompt.code] ?? prompt.code;
  const vinvoice = prompt.code.startsWith("VINVOICE_");
  const certOnly = prompt.code === "VINVOICE_GETCERT";
  return (
    <Dialog
      key={prompt.id}
      isOpen
      onClose={() => {
        if (Date.now() - shownAt.current < 400) return;
        answer(false);
      }}
      isDismissable={!busy}
      size="md"
      title={vinvoice ? "Trang hóa đơn điện tử yêu cầu dùng chữ ký số" : "Trang thuế điện tử yêu cầu ký số"}
      description={prompt.origin}
      footer={
        <>
          <Button variant="tertiary" isDisabled={busy} onPress={() => answer(false)}>
            Từ chối
          </Button>
          <Button isDisabled={busy || !cert || (needsPin && !pin)} onPress={() => answer(true)}>
            <PenLine className="size-4" />
            {certOnly ? "Chọn" : "Ký"}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <dl className="grid grid-cols-[7rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-[13px]">
          <dt className="text-muted">Yêu cầu</dt>
          <dd>
            {label} <span className="font-mono text-xs text-muted">{prompt.code}</span>
          </dd>
          {(prompt.count > 1 || prompt.code === "VINVOICE_SIGN_INVOICES") && (
            <>
              <dt className="text-muted">{prompt.code === "VINVOICE_SIGN_INVOICES" ? "Số hóa đơn" : "Số mục ký"}</dt>
              <dd>{prompt.count}</dd>
            </>
          )}
          {prompt.tin && (
            <>
              <dt className="text-muted">Mã số thuế</dt>
              <dd className="font-mono text-xs leading-5">{prompt.tin}</dd>
            </>
          )}
        </dl>
        {(prompt.details?.length ?? 0) > 0 && (
          <ul className="flex flex-col gap-1 break-words text-[13px]">
            {prompt.details.map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        )}
        {prompt.certificates.length > 1 ? (
          <SelectField
            label="Chứng thư"
            value={certId}
            onChange={setCertId}
            options={prompt.certificates.map((c) => ({
              value: c.id,
              label: `${c.fields.commonName} · ${c.fields.taxCode || c.issuerName} · đến ${formatDate(c.validTo)}`,
            }))}
          />
        ) : (
          cert && (
            <dl className="grid grid-cols-[7rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-[13px]">
              <dt className="text-muted">Chứng thư</dt>
              <dd className="truncate">
                {cert.fields.commonName} · {cert.fields.taxCode || cert.issuerName}
              </dd>
              <dt className="text-muted">Hiệu lực đến</dt>
              <dd>{formatDate(cert.validTo)}</dd>
            </dl>
          )
        )}
        {prompt.notice && <p className="rounded-lg bg-warning-soft px-3 py-2 text-[13px] text-warning">{prompt.notice}</p>}
        {needsPin && <SecretInput label="Mã PIN token" value={pin} onChange={setPin} showLabel="Hiện mã PIN" hideLabel="Ẩn mã PIN" autoFocus />}
        {prompt.coversNext && (
          <p className="text-[13px]" role="note">
            Lựa chọn này cũng cho phép lần ký ngay sau đó (trong khoảng 2 phút, đúng chứng thư và trang này) mà không hỏi lại. Chọn "Hai lần" trong mục Dịch vụ nếu muốn xác nhận từng bước.
          </p>
        )}
        {prompt.preApproved && (
          <p className="text-[13px]" role="note">
            Bạn đã chọn chứng thư này ở bước trước nên chỉ cần nhập mã PIN để ký.
          </p>
        )}
        <p className="text-xs text-muted">
          {vinvoice
            ? `Chỉ bấm ${certOnly ? "Chọn" : "Ký"} khi bạn vừa thao tác trên trang hóa đơn. Chữ ký số có giá trị pháp lý như chữ ký tay.`
            : "Chỉ bấm Ký khi bạn vừa thao tác ký trên trang thuế. Chữ ký số có giá trị pháp lý như chữ ký tay."}
          {prompt.sha1 && (vinvoice ? " Lệnh này dùng SHA-1 vì máy chủ hóa đơn tạo giá trị băm theo SHA-1." : " Lệnh này dùng SHA-1 theo đúng plugin gốc của cổng thuế.")}
          {cert?.source === "store" && " Windows sẽ hỏi PIN của token nếu cần."} Yêu cầu tự hủy sau {Math.round(prompt.timeoutSecs / 60)} phút.
        </p>
      </div>
    </Dialog>
  );
}
