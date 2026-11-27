import { scanEventBus } from "@/engine/scan-runner";
import { getSessionUser } from "@/lib/auth";
import { getScanById } from "@/lib/db";
import type { ScanRecord } from "@/lib/types";

export const dynamic = "force-dynamic";

export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getSessionUser();
  if (!user) {
    return new Response(JSON.stringify({ detail: "Authentication required" }), {
      status: 401,
      headers: { "Content-Type": "application/json" },
    });
  }

  const { id } = await context.params;
  const initial = getScanById(id);
  if (!initial) {
    return new Response(JSON.stringify({ detail: "Scan not found" }), {
      status: 404,
      headers: { "Content-Type": "application/json" },
    });
  }
  if (initial.userId !== user.id) {
    return new Response(JSON.stringify({ detail: "Forbidden" }), {
      status: 403,
      headers: { "Content-Type": "application/json" },
    });
  }

  const encoder = new TextEncoder();

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      let closed = false;

      const send = (record: ScanRecord) => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(`data: ${JSON.stringify(record)}\n\n`));
          if (record.status === "completed" || record.status === "failed") {
            cleanup();
          }
        } catch {
          cleanup();
        }
      };

      const onUpdate = (record: ScanRecord) => send(record);
      const keepalive = setInterval(() => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(": keepalive\n\n"));
        } catch {
          cleanup();
        }
      }, 15000);

      const cleanup = () => {
        if (closed) return;
        closed = true;
        clearInterval(keepalive);
        scanEventBus.off(`scan:${id}`, onUpdate);
        try {
          controller.close();
        } catch {
          // already closed
        }
      };

      request.signal.addEventListener("abort", cleanup);
      scanEventBus.on(`scan:${id}`, onUpdate);
      send(initial);
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    },
  });
}
