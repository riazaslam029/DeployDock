"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { ShieldCheck, LayoutGrid, History, LogOut, Menu, X, Github, Sun, Moon } from "lucide-react";
import type { SessionUser } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/primitives";

interface NavbarProps {
  user: SessionUser | null;
  githubOAuthConfigured?: boolean;
}

export function Navbar({ user, githubOAuthConfigured = false }: NavbarProps) {
  const pathname = usePathname();
  const router = useRouter();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [theme, setTheme] = useState<"dark" | "light">("dark");

  useEffect(() => {
    try {
      const saved = localStorage.getItem("deploydock_theme");
      if (saved === "light") {
        document.documentElement.classList.add("light");
        document.documentElement.classList.remove("dark");
        setTheme("light");
      }
    } catch {
      // ignore
    }
  }, []);

  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    setTheme(next);
    if (next === "light") {
      document.documentElement.classList.add("light");
      document.documentElement.classList.remove("dark");
    } else {
      document.documentElement.classList.add("dark");
      document.documentElement.classList.remove("light");
    }
    try {
      localStorage.setItem("deploydock_theme", next);
    } catch {
      // ignore
    }
  };

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await fetch("/api/auth/logout", { method: "POST" });
      router.push("/");
      router.refresh();
    } finally {
      setLoggingOut(false);
    }
  };

  const navLinks = user
    ? [
        { href: "/dashboard", label: "Repositories", icon: LayoutGrid },
        { href: "/scans", label: "Scan History", icon: History },
      ]
    : [];

  return (
    <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#070B12]/90 backdrop-blur-md">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
        <div className="flex items-center gap-8">
          <Link href="/" className="flex items-center gap-2.5 group">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-blue-500/30 bg-blue-500/10 text-blue-400 transition group-hover:border-blue-400/50 group-hover:bg-blue-500/20">
              <ShieldCheck className="h-5 w-5" strokeWidth={1.75} />
            </div>
            <div className="flex flex-col">
              <span className="font-display text-base font-bold tracking-tight text-slate-100">
                DeployDock
              </span>
              <span className="hidden sm:block font-mono text-[10px] uppercase tracking-widest text-slate-500">
                SecOps &amp; Ship
              </span>
            </div>
          </Link>

          {navLinks.length > 0 && (
            <nav className="hidden md:flex items-center gap-1" aria-label="Main navigation">
              {navLinks.map((item) => {
                const Icon = item.icon;
                const active = pathname.startsWith(item.href);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    className={cn(
                      "inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium transition",
                      active
                        ? "bg-blue-500/10 text-blue-400 border border-blue-500/20"
                        : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent"
                    )}
                  >
                    <Icon className="h-4 w-4" strokeWidth={1.75} />
                    {item.label}
                  </Link>
                );
              })}
            </nav>
          )}
        </div>

        <div className="hidden md:flex items-center gap-3">
          <button
            type="button"
            onClick={toggleTheme}
            aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
            title={theme === "dark" ? "Light mode" : "Dark mode"}
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-slate-800 bg-[#0D1420] text-slate-300 hover:border-slate-700 hover:text-white cursor-pointer"
          >
            {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
          {user ? (
            <>
              <div className="flex items-center gap-2.5 rounded-lg border border-slate-800 bg-[#0D1420] px-3 py-1.5">
                {user.avatarUrl ? (
                  // eslint-disable-next-line @next/next/no-img-element
                  <img
                    src={user.avatarUrl}
                    alt={user.login}
                    className="h-6 w-6 rounded-full border border-slate-700"
                  />
                ) : (
                  <div className="h-6 w-6 rounded-full bg-blue-600/30 flex items-center justify-center text-xs font-mono text-blue-300">
                    {user.login.slice(0, 2).toUpperCase()}
                  </div>
                )}
                <div className="flex items-center gap-2">
                  <span className="text-xs font-medium text-slate-200">{user.login}</span>
                  <span
                    className={cn(
                      "rounded px-1.5 py-0.5 font-mono text-[10px] uppercase",
                      user.mode === "oauth"
                        ? "bg-emerald-500/10 text-emerald-300 border border-emerald-500/20"
                        : "bg-violet-500/10 text-violet-300 border border-violet-500/20"
                    )}
                  >
                    {user.mode === "oauth" ? "GitHub OAuth" : "Demo Mode"}
                  </span>
                </div>
              </div>
              <Button
                variant="ghost"
                size="sm"
                onClick={handleLogout}
                disabled={loggingOut}
                aria-label="Sign out"
              >
                <LogOut className="h-4 w-4" strokeWidth={1.75} />
                <span>{loggingOut ? "Signing out..." : "Logout"}</span>
              </Button>
            </>
          ) : (
            <div className="flex items-center gap-2">
              {githubOAuthConfigured && (
                <a
                  href="/api/auth/github"
                  className="inline-flex min-h-[38px] items-center gap-2 rounded-lg bg-blue-600 px-3.5 py-1.5 text-sm font-medium text-white transition hover:bg-blue-500"
                >
                  <Github className="h-4 w-4" strokeWidth={1.75} />
                  Login with GitHub
                </a>
              )}
              <Link
                href="/dashboard"
                className="inline-flex min-h-[38px] items-center rounded-lg border border-slate-700 bg-[#0D1420] px-3.5 py-1.5 text-sm font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800"
              >
                Workspace
              </Link>
            </div>
          )}
        </div>

        <button
          type="button"
          className="md:hidden inline-flex h-10 w-10 items-center justify-center rounded-lg border border-slate-800 bg-[#0D1420] text-slate-300"
          onClick={() => setMobileOpen((v) => !v)}
          aria-label="Toggle navigation menu"
          aria-expanded={mobileOpen}
        >
          {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </div>

      {mobileOpen && (
        <div className="md:hidden border-t border-slate-800 bg-[#0A101B] px-4 py-4 space-y-2">
          {navLinks.map((item) => {
            const Icon = item.icon;
            const active = pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={() => setMobileOpen(false)}
                className={cn(
                  "flex items-center gap-2.5 rounded-lg px-3 py-2.5 text-sm font-medium",
                  active ? "bg-blue-500/10 text-blue-400" : "text-slate-300 hover:bg-slate-800/60"
                )}
              >
                <Icon className="h-4 w-4" strokeWidth={1.75} />
                {item.label}
              </Link>
            );
          })}
          {user ? (
            <div className="pt-2 border-t border-slate-800 flex items-center justify-between">
              <span className="text-xs font-mono text-slate-400">
                Signed in as <strong className="text-slate-200">{user.login}</strong>
              </span>
              <Button variant="danger" size="sm" onClick={handleLogout} disabled={loggingOut}>
                <LogOut className="h-3.5 w-3.5" />
                Logout
              </Button>
            </div>
          ) : (
            <Link
              href="/dashboard"
              onClick={() => setMobileOpen(false)}
              className="block w-full rounded-lg bg-blue-600 px-4 py-2.5 text-center text-sm font-medium text-white"
            >
              Open Workspace
            </Link>
          )}
        </div>
      )}
    </header>
  );
}
