import { LanguageSwitch, useI18n } from "@/lib/i18n";
import { ArrowRight, Building2, KeyRound, Lock, LogIn, Mail, ShieldCheck, User } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Navigate, useNavigate } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, ApiError, tokenStore } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Meta } from "@/lib/types";
import { Logo } from "@/components/Logo";
import { Button, ErrorBox } from "@/components/ui";

type Way = "oidc" | "saml" | "ldap";

export function LoginPage() {
  const { t } = useI18n();
  const { login, loginWithToken, authenticated } = useAuth();
  const navigate = useNavigate();
  const [mode, setMode] = useState<"password" | "sso" | "token">("password");
  const [org, setOrg] = useState(() => localStorage.getItem("aether.sso_org") ?? "");
  const [way, setWay] = useState<Way>(() => (["saml", "ldap"].includes(localStorage.getItem("aether.sso_way") ?? "") ? (localStorage.getItem("aether.sso_way") as Way) : "oidc"));
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState<string | null>(null); // null until the server asks for one
  const [token, setToken] = useState("");
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const meta = useQuery({ queryKey: ["meta"], queryFn: () => api.get<Meta>("/meta"), retry: false });

  // Returning from the identity provider: exchange the one-time code for a session.
  const exchanged = useRef(false);
  useEffect(() => {
    const q = new URLSearchParams(window.location.search);
    const code = q.get("sso_code");
    const ssoErr = q.get("sso_error");
    if (ssoErr) { setMode("sso"); setErr(new Error(ssoErr)); window.history.replaceState(null, "", "/login"); }
    if (!code || exchanged.current) return;
    exchanged.current = true;
    window.history.replaceState(null, "", "/login");
    setBusy(true);
    api.post<{ token: string }>("/auth/oidc/exchange", { code })
      .then((r) => loginWithToken(r.token, localStorage.getItem("aether.sso_remember") === "1"))
      .then(() => navigate("/"))
      .catch((e) => { setMode("sso"); setErr(e); })
      .finally(() => setBusy(false));
  }, [loginWithToken, navigate]);

  if (authenticated) return <Navigate to="/" replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      if (mode === "sso" && way === "ldap") {
        const r = await api.post<{ token: string }>(`/auth/ldap/${encodeURIComponent(org.trim())}/login`, { username, password, ...(code?.trim() && { code: code.trim() }) });
        localStorage.setItem("aether.sso_org", org.trim());
        localStorage.setItem("aether.sso_way", way);
        await loginWithToken(r.token, remember);
        navigate("/");
        return;
      }
      if (mode === "sso") {
        const start = `/api/v1/auth/${way}/${encodeURIComponent(org.trim())}/start?redirect=${encodeURIComponent("/login")}`;
        // Asked first without leaving, so that a provider that is not set up is explained here.
        const ready = await fetch(start, { redirect: "manual" });
        if (ready.type !== "opaqueredirect" && !ready.ok) {
          const problem = ((await ready.json().catch(() => null)) as { error?: { code?: string; message?: string } } | null)?.error;
          throw new ApiError(ready.status, problem?.code ?? "sign_in_failed", problem?.message ?? "Sign-in could not be started");
        }
        localStorage.setItem("aether.sso_way", way);
        localStorage.setItem("aether.sso_org", org.trim());
        localStorage.setItem("aether.sso_remember", remember ? "1" : "0");
        tokenStore.clear();
        window.location.assign(start);
        return;
      }
      if (mode === "password") await login(email, password, remember, code?.trim());
      else await loginWithToken(token.trim(), remember);
      navigate("/");
    } catch (e) {
      if (e instanceof ApiError && e.code === "second_factor_needed" && code === null) setCode("");
      else setErr(e);
    } finally {
      setBusy(false);
    }
  };

  const codeField = (
    <Field icon={<ShieldCheck className="size-4" />} label={t("Code from your authenticator app, or a recovery code")}>
      <input className="input ps-9 font-mono" autoComplete="one-time-code" required value={code ?? ""} onChange={(e) => setCode(e.target.value)} placeholder="123456" autoFocus />
    </Field>
  );

  return (
    <div className="aurora relative grid min-h-dvh place-items-center overflow-hidden px-4">
      <div className="grid-bg pointer-events-none absolute inset-0 [mask-image:radial-gradient(ellipse_at_center,black_30%,transparent_75%)]" />
      <Orbits />
      <div className="relative w-full max-w-[400px] animate-fade-in">
        <div className="mb-8 flex flex-col items-center text-center">
          <Logo className="size-14 drop-shadow-[0_0_30px_rgba(34,211,238,0.35)]" />
          <h1 className="mt-5 text-[26px] font-semibold tracking-[0.22em] text-white">AETHERION</h1>
          <p className="mt-1.5 text-[13px] text-ink-400">{t("Graph-native platform control plane")}</p>
          <div className="mt-3"><LanguageSwitch /></div>
        </div>
        <form onSubmit={submit} className="panel space-y-4 bg-ink-900/80 p-6">
          <div className="flex gap-1 rounded-lg border border-white/[0.06] bg-ink-950/50 p-1 text-xs">
            {(["password", "sso", "token"] as const).map((m) => (
              <button type="button" key={m} onClick={() => { setMode(m); setCode(null); }} className={`flex-1 rounded-md py-1.5 font-medium transition ${mode === m ? "bg-white/[0.08] text-white" : "text-ink-400 hover:text-ink-200"}`}>
                {t(m === "password" ? "Email & password" : m === "sso" ? "Single sign-on" : "API token")}
              </button>
            ))}
          </div>
          {mode === "password" ? (
            <>
              <Field icon={<Mail className="size-4" />} label={t("Email")}>
                <input className="input ps-9" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" autoFocus />
              </Field>
              <Field icon={<Lock className="size-4" />} label={t("Password")}>
                <input className="input ps-9" type="password" autoComplete="current-password" required value={password} onChange={(e) => { setPassword(e.target.value); setCode(null); }} placeholder="••••••••••••" />
              </Field>
              {code !== null && codeField}
            </>
          ) : mode === "sso" ? (
            <>
              <Field icon={<Building2 className="size-4" />} label={t("Organization")}>
                <input className="input ps-9" required pattern="[a-z0-9][a-z0-9-]{1,62}" value={org} onChange={(e) => setOrg(e.target.value.toLowerCase())} placeholder="acme" autoFocus />
              </Field>
              <Field icon={<LogIn className="size-4" />} label={t("How do you sign in?")}>
                <select className="input ps-9" value={way} onChange={(e) => { setWay(e.target.value as Way); setCode(null); setErr(null); }}>
                  <option value="oidc">OpenID Connect</option><option value="saml">SAML</option><option value="ldap">{t("Company directory")}</option>
                </select>
              </Field>
              {way === "ldap" && <>
                <Field icon={<User className="size-4" />} label={t("User name")}>
                  <input className="input ps-9" autoComplete="username" required value={username} onChange={(e) => { setUsername(e.target.value); setCode(null); }} />
                </Field>
                <Field icon={<Lock className="size-4" />} label={t("Password")}>
                  <input className="input ps-9" type="password" autoComplete="current-password" required value={password} onChange={(e) => { setPassword(e.target.value); setCode(null); }} placeholder="••••••••••••" />
                </Field>
                {code !== null && codeField}
              </>}
            </>
          ) : (
            <Field icon={<KeyRound className="size-4" />} label={t("Token")}>
              <input className="input ps-9 font-mono text-xs" required value={token} onChange={(e) => setToken(e.target.value)} placeholder="aet_…" autoFocus />
            </Field>
          )}
          <label className="flex items-center gap-2 text-[12.5px] text-ink-300">
            <input type="checkbox" className="size-3.5 accent-aether-400" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
            {t("Keep me signed in on this device")}
          </label>
          {err != null && <ErrorBox error={err} />}
          <Button type="submit" variant="primary" className="w-full" loading={busy}>
            {t("Sign in")} <ArrowRight className="size-4 rtl:rotate-180" />
          </Button>
        </form>
        <div className="mt-6 flex items-center justify-center gap-2 text-[11px] text-ink-500">
          <ShieldCheck className="size-3.5" />
          {meta.data ? `${meta.data.product} ${meta.data.version} · ${meta.data.cell_id} · ${meta.data.stage}` : t("Control plane unreachable")}
        </div>
      </div>
    </div>
  );
}

function Field({ icon, label, children }: { icon: React.ReactNode; label: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <span className="label">{label}</span>
      <span className="relative block">
        <span className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-ink-500">{icon}</span>
        {children}
      </span>
    </label>
  );
}

function Orbits() {
  return (
    <svg className="pointer-events-none absolute left-1/2 top-1/2 h-[900px] w-[900px] -translate-x-1/2 -translate-y-1/2 opacity-40" viewBox="0 0 900 900" aria-hidden>
      <defs>
        <linearGradient id="orb" x1="0" x2="1">
          <stop offset="0" stopColor="#22d3ee" stopOpacity="0.5" />
          <stop offset="1" stopColor="#a78bfa" stopOpacity="0.05" />
        </linearGradient>
      </defs>
      {[180, 270, 360, 440].map((r, i) => (
        <g key={r} style={{ transformOrigin: "450px 450px", animation: `spin ${60 + i * 25}s linear infinite ${i % 2 ? "reverse" : ""}` }}>
          <circle cx="450" cy="450" r={r} fill="none" stroke="url(#orb)" strokeWidth="1" strokeDasharray={i % 2 ? "2 10" : "none"} />
          <circle cx={450 + r} cy="450" r={i === 1 ? 4 : 2.5} fill={i % 2 ? "#a78bfa" : "#22d3ee"} />
        </g>
      ))}
      <style>{"@keyframes spin{to{transform:rotate(360deg)}}"}</style>
    </svg>
  );
}
