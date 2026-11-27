"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { Zap } from "lucide-react";
import { Button } from "@/components/ui/primitives";

export function DemoSignInButton({ primary = false }: { primary?: boolean }) {
  const router = useRouter();
  const [loading, setLoading] = useState(false);

  const handleDemo = async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/auth/demo", { method: "POST" });
      if (res.ok) {
        router.refresh();
      }
    } finally {
      setLoading(false);
    }
  };

  return (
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
  );
}
