// The only module that talks to the service, through the window's backend
// (docs/03-ui.md). The interface shows what the service says and decides
// nothing.

import { invoke } from "@tauri-apps/api/core";

export type UiErrorKind =
  | "no_service" // nothing serves the service's pipe
  | "wrong_server" // the pipe is served by another program
  | "not_authorized" // the service asks for an elevated administrator
  | "cancelled" // the user declined the elevation prompt
  | "failed";

export interface UiError {
  kind: UiErrorKind;
  message: string;
}

export function isUiError(value: unknown): value is UiError {
  return (
    typeof value === "object" &&
    value !== null &&
    "kind" in value &&
    "message" in value
  );
}

/** Any failure as a UiError, so views handle a single shape. */
export function asUiError(value: unknown): UiError {
  return isUiError(value)
    ? value
    : { kind: "failed", message: String(value) };
}

export interface SignatureInfo {
  version: number;
  published_at: string;
  rules_count: number;
  age_days: number;
  stale: boolean;
}

export interface ServiceStatus {
  service_version: string;
  signatures: SignatureInfo | null;
  real_time_protection: boolean;
  last_scan_at: string | null;
  quarantined_items: number;
}

export interface EventItem {
  id: number;
  occurred_at: string;
  kind: string;
  severity: "info" | "warning" | "high";
  file_path: string | null;
  threat_name: string | null;
  action: string | null;
  details: string | null;
  rule_author: string | null;
  rule_reference: string | null;
}

export interface EventPage {
  events: EventItem[];
  total: number;
}

export interface QuarantineItem {
  id: number;
  original_path: string;
  threat_name: string;
  status: "quarantined" | "restored" | "deleted" | "corrupt";
  quarantined_at: string;
  file_size: number;
}

export interface ExclusionItem {
  id: number;
  kind: "path" | "extension" | "process" | "hash";
  value: string;
  note: string | null;
  created_by: string;
  created_at: string;
}

export interface ExclusionList {
  items: ExclusionItem[];
  /** Stored rows the service ignored because they are not valid. */
  rejected: number;
}

export interface UpdateCheck {
  outcome: "up_to_date" | "installed" | "not_configured" | "failed";
  version: number | null;
  message: string | null;
}

export const api = {
  status: () => invoke<ServiceStatus>("status"),
  events: (limit: number) => invoke<EventPage>("events", { limit }),
  quarantine: () => invoke<QuarantineItem[]>("quarantine"),
  exclusions: () => invoke<ExclusionList>("exclusions"),
  checkForUpdates: () => invoke<UpdateCheck>("check_for_updates"),
  /** Runs the elevated helper: Windows asks for consent first (UAC). */
  addExclusion: (kind: ExclusionItem["kind"], value: string, note: string | null) =>
    invoke<void>("add_exclusion", { kind, value, note }),
  removeExclusion: (id: number) => invoke<void>("remove_exclusion", { id }),
};

/** "2026-12-08T10:00:00Z" as a local date and time. */
export function formatTime(iso: string | null): string {
  if (!iso) return "nunca";
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? iso
    : date.toLocaleString("es-ES", { dateStyle: "medium", timeStyle: "short" });
}
