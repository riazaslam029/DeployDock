import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/**
 * Redact sensitive strings so raw credentials are never stored, logged, or sent to the UI.
 */
export function redactSecret(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 8) {
    return "***REDACTED***";
  }
  const prefix = trimmed.slice(0, 4);
  const suffix = trimmed.slice(-3);
  return `${prefix}***REDACTED***${suffix}`;
}

export function formatRelativeTime(isoDate: string): string {
  const date = new Date(isoDate);
  if (Number.isNaN(date.getTime())) return "unknown";
  const diffMs = Date.now() - date.getTime();
  const minutes = Math.floor(diffMs / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return date.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
}

export function safeErrorMessage(error: unknown, fallback = "An unexpected error occurred"): string {
  if (error instanceof Error) {
    // Strip any accidental token-like strings from error messages
    return error.message
      .replace(/gh[pousr]_[A-Za-z0-9_]{10,}/g, "gh*_***REDACTED***")
      .replace(/AKIA[0-9A-Z]{16}/g, "AKIA***REDACTED***")
      .replace(/sk-[A-Za-z0-9_-]{12,}/g, "sk-***REDACTED***");
  }
  return fallback;
}
