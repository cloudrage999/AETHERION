import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "sonner";
import { renderSVG } from "uqr";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { dateTime } from "@/lib/format";
import { Badge, Button, Card, CopyButton, ErrorBox, Mono, Spinner } from "./ui";

type State = { enabled: boolean; since?: string; recovery_codes_left: number; needs_password: boolean };

/** Sets up, renews and turns off the signed-in person's second factor. */
export function SecondFactorPanel({ onShowing }: { onShowing?: (showing: boolean) => void }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["second-factor"], queryFn: () => api.get<State>("/auth/second-factor") });
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const settle = () => { setCode(""); void qc.invalidateQueries({ queryKey: ["second-factor"] }); };
  const start = useMutation({ mutationFn: () => api.post<{ secret: string; uri: string }>("/auth/second-factor", { current_password: password }), onSuccess: () => setPassword("") });
  const confirm = useMutation({ mutationFn: () => api.post<{ recovery_codes: string[] }>("/auth/second-factor/confirm", { code }), onSuccess: (r) => { start.reset(); onShowing?.(true); setCodes(r.recovery_codes); settle(); } });
  const renew = useMutation({ mutationFn: () => api.post<{ recovery_codes: string[] }>("/auth/second-factor/recovery-codes", { code }), onSuccess: (r) => { setCodes(r.recovery_codes); settle(); } });
  const off = useMutation({ mutationFn: () => api.post("/auth/second-factor/disable", { code }), onSuccess: () => { toast.success("Two-factor sign-in is off"); settle(); void qc.invalidateQueries({ queryKey: ["me"] }); } });
  const qr = useMemo(() => (start.data ? `data:image/svg+xml;utf8,${encodeURIComponent(renderSVG(start.data.uri, { border: 2 }))}` : ""), [start.data]);
  const codeField = (label: string) => (
    <label className="block text-xs text-ink-300">{label}<input className="input mt-1 font-mono" value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" /></label>
  );

  return (
    <Card title={<span className="inline-flex items-center gap-2"><ShieldCheck className="size-4 text-aether-300" />Two-factor sign-in</span>}
      subtitle="A code from an authenticator app, asked after your password." actions={q.data && <Badge tone={q.data.enabled ? "success" : "neutral"}>{q.data.enabled ? "on" : "off"}</Badge>}>
      {codes ? (
        <div className="space-y-3">
          <p className="text-[13px] text-ink-200">Save these recovery codes somewhere safe, away from your phone. Each one signs you in once if you lose it. They are not shown again.</p>
          <div className="grid gap-1 sm:grid-cols-2">{codes.map((c) => <Mono key={c} className="text-[13px] text-ink-100">{c}</Mono>)}</div>
          <div className="flex items-center gap-2"><CopyButton value={codes.join("\n")} /><Button variant="primary" onClick={() => { setCodes(null); onShowing?.(false); void qc.invalidateQueries({ queryKey: ["me"] }); }}>I saved them</Button></div>
        </div>
      ) : q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : q.data.enabled ? (
        <div className="space-y-3">
          <p className="text-[13px] text-ink-300">On since {dateTime(q.data.since)}. Recovery codes left: {q.data.recovery_codes_left}.</p>
          <div className="flex flex-wrap items-end gap-3">
            {codeField("Code from the app")}
            <Button loading={renew.isPending} disabled={!code.trim()} onClick={() => renew.mutate()}>New recovery codes</Button>
            <Button variant="danger" loading={off.isPending} disabled={!code.trim()} onClick={() => off.mutate()}>Turn off</Button>
          </div>
          {(renew.error ?? off.error) && <ErrorBox error={renew.error ?? off.error} />}
        </div>
      ) : start.data ? (
        <form className="flex flex-wrap gap-5" onSubmit={(e) => { e.preventDefault(); confirm.mutate(); }}>
          <img src={qr} alt="QR code for your authenticator app" className="size-44 rounded-lg bg-white" />
          <div className="min-w-0 max-w-sm flex-1 space-y-3">
            <p className="text-[13px] text-ink-200">Scan this with an authenticator app, or enter the key by hand, then type the six-digit code it shows.</p>
            <div className="flex items-center gap-2"><Mono className="break-all text-[12px] text-ink-300">{start.data.secret}</Mono><CopyButton value={start.data.secret} /></div>
            {codeField("Code")}
            <Button type="submit" variant="primary" loading={confirm.isPending} disabled={!code.trim()}>Turn on</Button>
            {confirm.error && <ErrorBox error={confirm.error} />}
          </div>
        </form>
      ) : (
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); start.mutate(); }}>
          <p className="text-[13px] text-ink-300">Turning it on signs out your other sessions. API tokens keep working.</p>
          <div className="flex flex-wrap items-end gap-3">
            {q.data.needs_password && <label className="text-xs text-ink-300">Current password<input className="input mt-1" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>}
            <Button type="submit" variant="primary" loading={start.isPending} disabled={q.data.needs_password && !password}>Set up</Button>
          </div>
          {start.error && <ErrorBox error={start.error} />}
        </form>
      )}
    </Card>
  );
}

/** Shown instead of an organization that asks for a second factor this session does not have. */
export function SecondFactorGate({ org, onShowing }: { org: string; onShowing: (showing: boolean) => void }) {
  const { logout } = useAuth();
  const q = useQuery({ queryKey: ["second-factor"], queryFn: () => api.get<State>("/auth/second-factor") });
  return (
    <main className="aurora grid min-h-dvh place-items-center p-4">
      <div className="w-full max-w-2xl space-y-4">
        <h1 className="text-lg font-semibold text-white">{org} asks for two-factor sign-in</h1>
        <p className="text-[13px] text-ink-300">Set it up here, or sign in through the organization’s single sign-on. Your other organizations are not affected.</p>
        <SecondFactorPanel onShowing={onShowing} />
        <Button onClick={() => void logout()}>{q.data?.enabled ? "Sign in again with a code" : "Sign out"}</Button>
      </div>
    </main>
  );
}
