import Link from "next/link";
import { ShieldAlert, ArrowLeft } from "lucide-react";

export default function NotFound() {
  return (
    <main className="min-h-screen bg-[#070B12] bg-atmosphere flex items-center justify-center px-4">
      <div className="max-w-md w-full rounded-2xl border border-slate-800 bg-[#0D1420] p-8 text-center">
        <div className="mx-auto mb-5 flex h-12 w-12 items-center justify-center rounded-xl border border-blue-500/20 bg-blue-500/10 text-blue-400">
          <ShieldAlert className="h-6 w-6" strokeWidth={1.75} />
        </div>
        <p className="font-mono text-xs uppercase tracking-widest text-blue-400">404 — Route Not Found</p>
        <h1 className="mt-2 font-display text-2xl font-semibold text-slate-100">
          Endpoint unreachable
        </h1>
        <p className="mt-2 text-sm text-slate-400">
          The page or scan workspace you requested does not exist or has expired.
        </p>
        <div className="mt-6 flex items-center justify-center gap-3">
          <Link
            href="/"
            className="inline-flex min-h-[40px] items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-blue-500"
          >
            <ArrowLeft className="h-4 w-4" strokeWidth={1.75} />
            Back to Home
          </Link>
          <Link
            href="/dashboard"
            className="inline-flex min-h-[40px] items-center rounded-lg border border-slate-700 bg-slate-900/60 px-4 py-2 text-sm font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800"
          >
            Dashboard
          </Link>
        </div>
      </div>
    </main>
  );
}
