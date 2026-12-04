import { tokenStore } from "./api";
import type { AetherEvent } from "./types";

// Streams org events over SSE using fetch so the token travels in the
// Authorization header rather than the URL. Reconnects with capped backoff.
export function subscribeEvents(org: string, onEvent: (e: AetherEvent) => void, onState: (s: "live" | "connecting" | "offline") => void): () => void {
  let stopped = false;
  let ctrl: AbortController | null = null;
  let attempt = 0;

  const run = async () => {
    while (!stopped) {
      onState("connecting");
      ctrl = new AbortController();
      try {
        const tok = tokenStore.get();
        const res = await fetch(`/api/v1/orgs/${encodeURIComponent(org)}/events/stream`, {
          headers: { Accept: "text/event-stream", ...(tok ? { Authorization: `Bearer ${tok}` } : {}) },
          signal: ctrl.signal,
        });
        if (!res.ok || !res.body) throw new Error(`stream ${res.status}`);
        onState("live");
        attempt = 0;
        const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
        let buf = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += value;
          let idx: number;
          while ((idx = buf.indexOf("\n\n")) >= 0) {
            const frame = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            const data = frame
              .split("\n")
              .filter((l) => l.startsWith("data:"))
              .map((l) => l.slice(5).trimStart())
              .join("\n");
            if (data) {
              try {
                onEvent(JSON.parse(data) as AetherEvent);
              } catch {
                /* ignore malformed frame */
              }
            }
          }
        }
      } catch {
        if (stopped) return;
      }
      onState("offline");
      attempt++;
      const wait = Math.min(15000, 500 * 2 ** attempt) * (0.5 + Math.random() / 2);
      await new Promise((r) => setTimeout(r, wait));
    }
  };
  void run();
  return () => {
    stopped = true;
    ctrl?.abort();
  };
}
