import esignerLogo from "../assets/services/esigner.png";
import ctsigninghubLogo from "../assets/services/ctsigninghub.png";
import vnptLogo from "../assets/brands/vnpt-ca.jpg";

interface ServiceBrand {
  name: string;
  version: string;
  /** Without a logo the service shows a plain text badge (`badge`). */
  logo?: string;
  badge?: string;
}

export const serviceBrands = {
  esign: { name: "eSigner", version: "1.1.0", logo: esignerLogo },
  ctsign: { name: "CTSigningHub", version: "1.2.0", logo: ctsigninghubLogo },
  vnpt: { name: "VNPT-CA Plugin", version: "Thử nghiệm", logo: vnptLogo },
  // Interoperable helper, not affiliated with the website's operator: no vendor logo.
  vinvoice: { name: "vInvoice", version: "Thử nghiệm", badge: "vI" },
} as const satisfies Record<string, ServiceBrand>;

export function ServiceLogo({ service, className }: { service: keyof typeof serviceBrands; className?: string }) {
  const brand: ServiceBrand = serviceBrands[service];
  if (!brand.logo)
    return (
      <span
        role="img"
        aria-label={`Biểu tượng ${brand.name}`}
        className={`${className ?? ""} grid place-items-center rounded-md bg-accent/10 text-[10px] font-bold leading-none text-accent`}
      >
        {brand.badge}
      </span>
    );
  return <img src={brand.logo} alt={`Logo ${brand.name}`} className={className} draggable={false} />;
}
