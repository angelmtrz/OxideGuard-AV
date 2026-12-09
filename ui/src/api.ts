// The only module that talks to the service, through the window's backend
// (docs/03-ui.md). The interface shows what the service says and decides
// nothing.

import { invoke } from "@tauri-apps/api/core";

export type UiErrorKind =
  | "no_service" // nothing serves the service's pipe
  | "wrong_server" // the pipe is served by another program
  | "not_authorized" // the service asks for an elevated administrator
  | "cancelled" // the user declined the elevation prompt
  | "destination" // a restore cannot write to the original place
  | "corrupt" // the copy in the vault is damaged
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
  return isUiError(value) ? value : { kind: "failed", message: String(value) };
}

/** The service cannot be reached: the whole window shows it. */
export function isConnectionLost(error: UiError): boolean {
  return error.kind === "no_service" || error.kind === "wrong_server";
}

export interface SignatureInfo {
  version: number;
  published_at: string;
  rules_count: number;
  age_days: number;
  stale: boolean;
}

export type ScanKind = "quick" | "full" | "custom";
export type ScanStatus = "running" | "paused" | "done" | "cancelled" | "failed";

export interface ScanInfo {
  job_id: number;
  kind: ScanKind;
  status: ScanStatus;
  files_scanned: number;
  files_skipped: number;
  threats_found: number;
  /** Only known while the scan runs. */
  quarantined: number | null;
  current_path: string | null;
  started_at: string;
  finished_at: string | null;
  elapsed_seconds: number;
}

export function isScanActive(scan: ScanInfo | null | undefined): boolean {
  return scan?.status === "running" || scan?.status === "paused";
}

export interface ServiceStatus {
  service_version: string;
  signatures: SignatureInfo | null;
  real_time_protection: boolean;
  last_scan_at: string | null;
  quarantined_items: number;
  /** The scan in progress, or the last one. */
  scan: ScanInfo | null;
}

export type EventKind = "detection" | "scan" | "update" | "config" | "license" | "error";
export type Severity = "info" | "warning" | "high";

export interface EventItem {
  id: number;
  occurred_at: string;
  kind: EventKind;
  severity: Severity;
  file_path: string | null;
  sha256: string | null;
  threat_name: string | null;
  actor: string | null;
  action: string | null;
  details: string | null;
  rule_author: string | null;
  rule_reference: string | null;
}

export interface EventPage {
  events: EventItem[];
  total: number;
}

export interface HistoryFilter {
  /** Events from this moment, ISO 8601 in UTC. */
  from: string | null;
  kind: EventKind | null;
  severity: Severity | null;
}

export interface QuarantineItem {
  id: number;
  original_path: string;
  sha256: string;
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

export interface Settings {
  /** Where signature updates come from; null means automatic updates are off. */
  update_url: string | null;
}

export const api = {
  status: () => invoke<ServiceStatus>("status"),
  settings: () => invoke<Settings>("settings"),
  /** The view a notification asked for when it opened the window. */
  launchView: () => invoke<"home" | "quarantine">("launch_view"),
  events: (filter: HistoryFilter, beforeId: number | null, limit: number) =>
    invoke<EventPage>("events", { filter, beforeId, limit }),
  /** Writes the filtered history to the Downloads folder; returns where. */
  exportEvents: (filter: HistoryFilter) => invoke<string>("export_events", { filter }),
  quarantine: () => invoke<QuarantineItem[]>("quarantine"),
  exclusions: () => invoke<ExclusionList>("exclusions"),
  checkForUpdates: () => invoke<UpdateCheck>("check_for_updates"),
  startScan: (kind: "quick" | "full") => invoke<ScanInfo>("start_scan", { kind }),
  controlScan: (action: "pause" | "resume" | "cancel") =>
    invoke<ScanInfo>("control_scan", { action }),

  // These run the elevated helper: Windows asks for consent first (UAC).
  startCustomScan: (paths: string[]) => invoke<void>("start_custom_scan", { paths }),
  addExclusion: (kind: ExclusionItem["kind"], value: string, note: string | null) =>
    invoke<void>("add_exclusion", { kind, value, note }),
  removeExclusion: (id: number) => invoke<void>("remove_exclusion", { id }),
  deleteQuarantined: (id: number) => invoke<void>("delete_quarantined", { id }),
  restoreQuarantined: (id: number, excludeHash: boolean, to: string | null) =>
    invoke<void>("restore_quarantined", { id, excludeHash, to }),
  /** null clears the address and turns automatic updates off. */
  setUpdateUrl: (url: string | null) => invoke<void>("set_update_url", { url }),
};

/** "2026-12-08T10:00:00Z" as a local date and time. */
export function formatTime(iso: string | null): string {
  if (!iso) return "nunca";
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? iso
    : date.toLocaleString("es-ES", { dateStyle: "medium", timeStyle: "short" });
}

export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toLocaleString("es-ES", { maximumFractionDigits: 1 })} ${units[unit]}`;
}

export const scanKindLabel: Record<ScanKind, string> = {
  quick: "rápido",
  full: "completo",
  custom: "personalizado",
};
