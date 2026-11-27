import React from "react";
import { cn } from "@/lib/utils";
import type { Severity } from "@/lib/types";

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md" | "lg";
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant = "primary", size = "md", disabled, children, ...props }, ref) => {
    const variants = {
      primary:
        "bg-blue-600 text-white hover:bg-blue-500 border border-blue-500/40 shadow-sm shadow-blue-950/50",
      secondary:
        "bg-[#121B2B] text-slate-200 hover:bg-slate-800 border border-slate-700/80 hover:border-slate-600",
      ghost:
        "bg-transparent text-slate-300 hover:text-white hover:bg-slate-800/60 border border-transparent",
      danger:
        "bg-rose-600/15 text-rose-300 hover:bg-rose-600/25 border border-rose-500/30",
    };

    const sizes = {
      sm: "min-h-[34px] px-3 py-1.5 text-xs rounded-lg",
      md: "min-h-[40px] px-4 py-2 text-sm rounded-lg",
      lg: "min-h-[46px] px-5 py-2.5 text-sm rounded-xl",
    };

    return (
      <button
        ref={ref}
        disabled={disabled}
        className={cn(
          "inline-flex items-center justify-center gap-2 font-medium transition duration-150 cursor-pointer",
          "active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:ring-offset-2 focus-visible:ring-offset-[#070B12]",
          "disabled:opacity-50 disabled:cursor-not-allowed disabled:active:scale-100",
          variants[variant],
          sizes[size],
          className
        )}
        {...props}
      >
        {children}
      </button>
    );
  }
);
Button.displayName = "Button";

export function Panel({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div
      className={cn(
        "rounded-xl border border-slate-800/90 bg-[#0D1420] shadow-sm",
        className
      )}
    >
      {children}
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const styles: Record<Severity, string> = {
    CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/30",
    HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/30",
    MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    LOW: "bg-sky-500/15 text-sky-300 border-sky-500/30",
    UNKNOWN: "bg-slate-700/40 text-slate-300 border-slate-600/50",
  };

  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium tracking-wide",
        styles[severity]
      )}
    >
      {severity}
    </span>
  );
}

export function GradeBadge({ grade, size = "md" }: { grade: string; size?: "sm" | "md" | "lg" }) {
  const styles: Record<string, string> = {
    A: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    B: "bg-blue-500/15 text-blue-300 border-blue-500/30",
    C: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    D: "bg-orange-500/15 text-orange-300 border-orange-500/30",
    F: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  };

  const sizeClass =
    size === "lg"
      ? "h-12 w-12 text-xl rounded-xl"
      : size === "sm"
        ? "h-6 w-6 text-xs rounded-md"
        : "h-8 w-8 text-sm rounded-lg";

  return (
    <span
      className={cn(
        "inline-flex items-center justify-center border font-mono font-bold",
        sizeClass,
        styles[grade] || styles.C
      )}
    >
      {grade}
    </span>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return (
    <div
      className={cn(
        "animate-pulse rounded-lg bg-slate-800/70",
        className
      )}
    />
  );
}
