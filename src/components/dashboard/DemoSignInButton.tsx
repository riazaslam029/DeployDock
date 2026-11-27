"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { Zap } from "lucide-react";
import { Button } from "@/components/ui/primitives";

export function DemoSignInButton({ primary = false }: { primary?: boolean }) {
  const router = useRouter();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleDemo = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/auth/demo", { method: "POST" });
      if (!res.ok) {
        const data = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(data.detail || "Failed to start demo session");
      }
      router.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start demo session");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-2">
      <Button
        variant={primary ? "primary" : "secondary"}
        size="lg"
        className="w-full"
        onClick={handleDemo}
        disabled={loading}
      >
        <Zap className="h-4 w-4" />
        <span>{loading ? "Starting Workspace..." : "Launch Demo & Public Scanner"}</span>
      </Button>
      {error && (
        <p role="alert" className="text-xs text-rose-400">
          {error}
        </p>
      )}
    </div>
  );
}
