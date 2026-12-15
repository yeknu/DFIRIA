import { t } from "@/i18n";
import type { Asset } from "@/lib/types";

// DFIRIA host/account details live in the asset's extra object (see db/asset_dfir.go).

function extraString(a: Asset, key: string): string {
  const v = a.extra?.[key];
  return typeof v === "string" ? v : "";
}

function extraList(a: Asset, key: string): string[] {
  const v = a.extra?.[key];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

export interface HostDetails {
  fqdn: string;
  os: string;
  role: string;
  ips: string[];
}

export interface AccountDetails {
  displayName: string;
  accountType: string;
  sid: string;
  privileged?: boolean;
  hosts: string[];
}

export function hostDetails(a: Asset): HostDetails {
  const ips = extraList(a, "ips");
  return {
    fqdn: extraString(a, "fqdn"),
    os: extraString(a, "os"),
    role: extraString(a, "role"),
    ips: ips.length > 0 ? ips : a.ip ? [a.ip] : [],
  };
}

export function accountDetails(a: Asset): AccountDetails {
  const privileged = a.extra?.privileged;
  const displayName = extraString(a, "display_name");
  return {
    displayName: displayName !== "" ? displayName : (a.account ?? ""),
    accountType: extraString(a, "account_type"),
    sid: extraString(a, "sid"),
    privileged: typeof privileged === "boolean" ? privileged : undefined,
    hosts: extraList(a, "hosts"),
  };
}

// accountTypeLabel keeps literal t() calls so the i18n check covers every value.
export function accountTypeLabel(type: string): string {
  switch (type) {
    case "user":
      return t("User account");
    case "service":
      return t("Service account");
    case "machine":
      return t("Machine account");
    case "cloud":
      return t("Cloud account");
    case "unknown":
      return t("Unknown");
    default:
      return type;
  }
}
