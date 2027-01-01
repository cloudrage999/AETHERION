import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileText, Lightbulb, ListChecks, Plus, Rocket, Sparkles } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { loaded, usePaged } from "@/lib/pages";
import { useOrg } from "@/lib/org";
import { Modal } from "@/components/Modal";
import { Badge, Button, Card, Empty, ErrorBox, Mono, MoreButton, PageHeader, Spinner, Stat } from "@/components/ui";

// Startup workspace (CAP-UXW-002): idea intake, requirements discovery, specification and
// architecture proposals (CAP-S2P-001..004), then the hand-off to delivery and operations.

type Constraints = { budget_monthly?: number; currency?: string; deadline?: string; compliance?: string[] };
type Idea = { id: string; name: string; title: string; problem: string; audience: string; value: string; constraints: Constraints; answers: Record<string, unknown>; status: string; service_id?: string; decision?: Record<string, unknown>; created_at: string };
type Question = { key: string; text: string; type: "enum" | "bool" | "list" | "int" | "text"; options?: string[]; required: boolean; why: string };
type Discovery = { answers: Record<string, unknown>; open: Question[]; complete: boolean };
type Requirement = { id: string; key: string; kind: string; priority: string; text: string; source: string };
type Spec = { id: string; version: number; status: string; markdown: string; digest: string; created_by: string; approved_by?: string; created_at: string };
type Component = { kind: string; choice: string; instances: number; why: string };
type Proposal = { key: string; title: string; summary: string; score: number; reasons: { points: number; why: string }[]; tradeoffs: string[]; cost_class: string; availability_slo?: number; components: Component[]; blueprints: { name: string; version: string }[]; recommended: boolean; stack: { id: string; runtime: string } };
type Proposals = { proposals: Proposal[]; spec_version: number; basis: string };

const statusTone = (s: string) => (s === "accepted" ? "success" : s === "specified" ? "violet" : s === "discovering" ? "info" : "neutral") as "success" | "violet" | "info" | "neutral";
const prioTone = (p: string) => (p === "must" ? "danger" : p === "should" ? "warning" : "neutral") as "danger" | "warning" | "neutral";

export default function StartupPage() {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const ideas = usePaged<{ items: Idea[] }>([slug, "ideas"], `${base}/product-ideas`);
  const [sel, setSel] = useState<string>("");
  const [open, setOpen] = useState(false);
  const items = ideas.data?.items ?? [];
  const current = items.find((i) => i.id === sel) ?? items[0];
  return (
    <div className="space-y-6">
      <PageHeader icon={<Lightbulb className="size-5" />} title="Startup workspace"
        subtitle="From an idea to an accepted architecture: discovery questions, requirements, a reviewed specification and architecture proposals with their reasons. Rule-based; no AI needed."
        actions={can("project:write") && <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => setOpen(true)}>New idea</Button>} />
      <div className="grid gap-4 sm:grid-cols-4">
        <Stat label="Ideas" value={loaded(ideas)} icon={<Lightbulb className="size-4" />} />
        <Stat label="In discovery" value={`${items.filter((i) => i.status === "discovering" || i.status === "intake").length}`} tone="info" icon={<ListChecks className="size-4" />} />
        <Stat label="Specified" value={`${items.filter((i) => i.status === "specified").length}`} tone="violet" icon={<FileText className="size-4" />} />
        <Stat label="Architecture accepted" value={`${items.filter((i) => i.status === "accepted").length}`} tone="success" icon={<CheckCircle2 className="size-4" />} />
      </div>
      {ideas.isPending ? <Spinner /> : ideas.error ? <ErrorBox error={ideas.error} /> : items.length === 0 ? (
        <Card><Empty icon={<Lightbulb className="size-5" />} title="No ideas yet">Start with the problem, who has it and what they gain.</Empty></Card>
      ) : (
        <div className="grid gap-6 xl:grid-cols-[280px_1fr]">
          <Card title="Ideas" bodyClass="p-0">
            <ul>{items.map((i) => (
              <li key={i.id}>
                <button className={`w-full border-b border-white/5 px-4 py-3 text-start hover:bg-white/[0.04] ${current?.id === i.id ? "bg-white/[0.06]" : ""}`} onClick={() => setSel(i.id)}>
                  <div className="text-ink-100">{i.title}</div>
                  <div className="mt-1 flex items-center gap-2 text-[11px] text-ink-500"><Badge tone={statusTone(i.status)}>{i.status}</Badge>{timeAgo(i.created_at)}</div>
                </button>
              </li>
            ))}</ul>
          <MoreButton q={ideas} /></Card>
          {current && <IdeaView key={current.id} idea={current} />}
        </div>
      )}
      <NewIdea open={open} onClose={() => setOpen(false)} onCreated={(id) => { setSel(id); void qc.invalidateQueries({ queryKey: [slug, "ideas"] }); }} />
    </div>
  );
}

function NewIdea({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (id: string) => void }) {
  const { base } = useOrg();
  const [f, setF] = useState({ name: "", title: "", problem: "", audience: "", value: "", budget: "", currency: "EUR", deadline: "" });
  const create = useMutation({
    mutationFn: () => api.post<Idea>(`${base}/product-ideas`, {
      name: f.name, title: f.title, problem: f.problem, audience: f.audience, value: f.value,
      constraints: { budget_monthly: f.budget ? Number(f.budget) : 0, currency: f.budget ? f.currency : "", deadline: f.deadline },
    }),
    onSuccess: (x) => { toast.success("Idea recorded"); onClose(); onCreated(x.id); },
    onError: (e) => toast.error((e as Error).message),
  });
  const field = (k: keyof typeof f, label: string, area = false) => (
    <label className="block text-[12px] text-ink-400">{label}
      {area ? <textarea aria-label={label} className="input mt-1 h-20" value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />
        : <input aria-label={label} className="input mt-1" value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />}
    </label>
  );
  return (
    <Modal open={open} onClose={onClose} title="New idea" subtitle="What problem, for whom, and why it matters."
      footer={<Button variant="primary" loading={create.isPending} onClick={() => create.mutate()}>Record idea</Button>}>
      <div className="space-y-3">
        {field("name", "Short name (lowercase, dashes)")}{field("title", "Title")}{field("problem", "Problem", true)}{field("audience", "Audience")}{field("value", "Value")}
        <div className="grid grid-cols-3 gap-3">{field("budget", "Monthly budget")}{field("currency", "Currency")}{field("deadline", "Launch by (YYYY-MM-DD)")}</div>
      </div>
    </Modal>
  );
}

function IdeaView({ idea }: { idea: Idea }) {
  const { slug, base, can } = useOrg();
  const qc = useQueryClient();
  const p = `${base}/product-ideas/${idea.id}`;
  const disc = useQuery({ queryKey: [slug, "idea-q", idea.id], queryFn: () => api.get<Discovery>(`${p}/questions`) });
  const reqs = useQuery({ queryKey: [slug, "idea-r", idea.id], queryFn: () => api.get<{ items: Requirement[] }>(`${p}/requirements`) });
  const specs = useQuery({ queryKey: [slug, "idea-s", idea.id], queryFn: () => api.get<{ items: Spec[] }>(`${p}/specs`) });
  const approved = (specs.data?.items ?? []).find((s) => s.status === "approved");
  const props = useQuery({ queryKey: [slug, "idea-p", idea.id, approved?.id], enabled: !!approved, queryFn: () => api.get<Proposals>(`${p}/architecture-proposals`) });
  const refresh = () => ["ideas", "idea-q", "idea-r", "idea-s", "idea-p"].forEach((k) => void qc.invalidateQueries({ queryKey: [slug, k] }));
  const onError = (e: unknown) => toast.error((e as Error).message);
  const answer = useMutation({ mutationFn: (a: Record<string, unknown>) => api.post(`${p}/answers`, a), onSuccess: refresh, onError });
  const spec = useMutation({ mutationFn: () => api.post<Spec>(`${p}/specs`), onSuccess: (s) => { toast.success(`Specification v${s.version} drafted`); refresh(); }, onError });
  const approve = useMutation({ mutationFn: (id: string) => api.post(`${p}/specs/${id}/approve`), onSuccess: () => { toast.success("Specification approved"); refresh(); }, onError });
  const accept = useMutation({ mutationFn: (key: string) => api.post(`${p}/architecture-proposals/${key}/accept`), onSuccess: () => { toast.success("Architecture accepted; the service is created"); refresh(); }, onError });
  const writable = can("project:write") && idea.status !== "accepted";
  const latest = specs.data?.items[0];
  return (
    <div className="space-y-6">
      <Card title={idea.title} subtitle={<><Mono>{idea.name}</Mono> · {idea.audience}</>} actions={<Badge tone={statusTone(idea.status)}>{idea.status}</Badge>}>
        <p className="text-[13px] text-ink-200">{idea.problem}</p>
        {idea.value && <p className="mt-2 text-[12.5px] text-ink-400">{idea.value}</p>}
        {(idea.constraints.budget_monthly || idea.constraints.deadline) && (
          <p className="mt-2 text-[12px] text-ink-500">
            {idea.constraints.budget_monthly ? `Budget ${idea.constraints.budget_monthly} ${idea.constraints.currency}/month` : ""}
            {idea.constraints.deadline ? ` · launch by ${idea.constraints.deadline}` : ""}
          </p>
        )}
        {idea.status === "accepted" && idea.service_id && (
          <div className="mt-3 flex flex-wrap gap-2 text-[12.5px]">
            <Link className="text-aether-300 hover:underline" to={`/orgs/${slug}/incidents`}>Operations service</Link>
            <Link className="text-aether-300 hover:underline" to={`/orgs/${slug}/delivery`}>Delivery</Link>
            <Link className="text-aether-300 hover:underline" to={`/orgs/${slug}/blueprints`}>Blueprints</Link>
          </div>
        )}
      </Card>

      <Card title="Discovery" subtitle={disc.data?.complete ? "Every required question is answered." : "Answer the open questions; follow-ups appear when an answer needs them."}>
        {disc.isPending ? <Spinner /> : disc.error ? <ErrorBox error={disc.error} /> : disc.data.open.length === 0 ? <Empty title="No open questions" /> : (
          <div className="space-y-4">{disc.data.open.map((q) => <QuestionField key={q.key} q={q} disabled={!writable || answer.isPending} onAnswer={(v) => answer.mutate({ [q.key]: v })} />)}</div>
        )}
      </Card>

      <Card title="Requirements" subtitle="Derived from the answers; must before should before could." bodyClass="p-0"
        actions={writable && <Button size="sm" variant="primary" disabled={!disc.data?.complete} loading={spec.isPending} onClick={() => spec.mutate()}>Draft specification</Button>}>
        {reqs.isPending ? <Spinner /> : (reqs.data?.items ?? []).length === 0 ? <Empty title="No requirements yet" /> : (
          <table className="table-base"><thead><tr><th>Priority</th><th>Requirement</th><th>Kind</th><th>Source</th></tr></thead>
            <tbody>{reqs.data!.items.map((r) => (
              <tr key={r.id}><td><Badge tone={prioTone(r.priority)}>{r.priority}</Badge></td><td className="text-ink-100">{r.text}<div className="text-[11px] text-ink-500"><Mono>{r.key}</Mono></div></td>
                <td className="text-[12px]">{r.kind.replace("_", "-")}</td><td className="text-[12px] text-ink-500">{r.source}</td></tr>
            ))}</tbody></table>
        )}
      </Card>

      {latest && (
        <Card title={`Specification v${latest.version}`} subtitle={<><Badge tone={latest.status === "approved" ? "success" : "info"}>{latest.status}</Badge> <Mono>{latest.digest.slice(0, 19)}…</Mono> · by {latest.created_by}{latest.approved_by ? ` · approved by ${latest.approved_by}` : ""}</>}
          actions={latest.status === "draft" && can("project:write") && <Button size="sm" variant="success" loading={approve.isPending} onClick={() => approve.mutate(latest.id)}>Approve</Button>}>
          <pre className="max-h-80 overflow-auto whitespace-pre-wrap text-[12px] text-ink-300">{latest.markdown}</pre>
          {latest.status === "draft" && <p className="mt-2 text-[11.5px] text-ink-500">Someone other than the author approves it.</p>}
        </Card>
      )}

      {idea.service_id && <LaunchCard serviceId={idea.service_id} constraints={idea.constraints} />}

      {approved && (
        <Card title="Architecture proposals" subtitle={props.data?.basis}>
          {props.isPending ? <Spinner /> : props.error ? <ErrorBox error={props.error} /> : (
            <div className="grid gap-4 lg:grid-cols-2">{props.data.proposals.map((x) => (
              <div key={x.key} className="rounded-xl border border-white/10 bg-white/[0.02] p-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-ink-100">{x.title}</div>
                  <div className="flex gap-1">{x.recommended && <Badge tone="success" dot><Sparkles className="size-3" /> recommended</Badge>}<Badge tone="neutral">score {x.score}</Badge><Badge tone="violet">cost {x.cost_class}</Badge></div>
                </div>
                <p className="mt-1 text-[12.5px] text-ink-400">{x.summary}</p>
                <ul className="mt-3 space-y-1 text-[12px] text-ink-300">{x.components.map((c, i) => <li key={i}><Mono>{c.kind}</Mono> {c.choice}{c.instances > 1 ? ` ×${c.instances}` : ""} <span className="text-ink-500">— {c.why}</span></li>)}</ul>
                <ul className="mt-3 space-y-0.5 text-[11.5px]">{x.reasons.map((r, i) => <li key={i} className={r.points >= 0 ? "text-emerald-300" : "text-rose-300"}>{r.points >= 0 ? "+" : ""}{r.points} {r.why}</li>)}</ul>
                <ul className="mt-2 list-disc ps-4 text-[11.5px] text-ink-400">{x.tradeoffs.map((t, i) => <li key={i}>{t}</li>)}</ul>
                <div className="mt-2 text-[11.5px] text-ink-500">SLO {x.availability_slo ? `${x.availability_slo}%` : "best effort"} · blueprints: {x.blueprints.map((b) => `${b.name}@${b.version}`).join(", ") || "none yet"}</div>
                {writable && can("ops:configure") && <Button className="mt-3" size="sm" variant={x.recommended ? "primary" : "secondary"} icon={<Rocket className="size-3.5" />} loading={accept.isPending} onClick={() => accept.mutate(x.key)}>Accept</Button>}
              </div>
            ))}</div>
          )}
        </Card>
      )}
    </div>
  );
}

function QuestionField({ q, disabled, onAnswer }: { q: Question; disabled: boolean; onAnswer: (v: unknown) => void }) {
  const [v, setV] = useState("");
  const submit = () => {
    if (q.type === "list") onAnswer(v.split(",").map((s) => s.trim()).filter(Boolean));
    else if (q.type === "int") onAnswer(Number(v));
    else onAnswer(v);
  };
  return (
    <div data-question={q.key}>
      <div className="text-[13px] text-ink-100">{q.text} {q.required && <span className="text-rose-300">*</span>}</div>
      <div className="mb-1.5 text-[11px] text-ink-500">{q.why}</div>
      {q.type === "enum" ? (
        <div className="flex flex-wrap gap-2">{q.options!.map((o) => <Button key={o} size="sm" disabled={disabled} onClick={() => onAnswer(o)}>{o.replace("_", " ")}</Button>)}</div>
      ) : q.type === "bool" ? (
        <div className="flex gap-2"><Button size="sm" disabled={disabled} onClick={() => onAnswer(true)}>Yes</Button><Button size="sm" disabled={disabled} onClick={() => onAnswer(false)}>No</Button></div>
      ) : (
        <div className="flex gap-2">
          <input aria-label={q.text} className="input" placeholder={q.type === "list" ? "comma-separated" : ""} value={v} onChange={(e) => setV(e.target.value)} />
          <Button size="sm" disabled={disabled || !v.trim()} onClick={submit}>Save</Button>
        </div>
      )}
    </div>
  );
}

type Delivery = { next: string; release?: { version: string }; stages: { stage: string; state: string; explanation: string; running_version?: string | null }[] };
type Readiness = { id: string; profile: string; verdict: string; passed: number; total: number; blocking: string[]; created_at: string };
type Pipeline = { id: string; name: string; provider: string };

// After acceptance the workspace follows the product to launch: CI pipelines, the delivery path
// and readiness verdicts for its service.
function LaunchCard({ serviceId, constraints }: { serviceId: string; constraints: Constraints }) {
  const { slug, base } = useOrg();
  const dv = useQuery({ queryKey: [slug, "idea-dv", serviceId], queryFn: () => api.get<Delivery>(`${base}/ops/services/${serviceId}/delivery`) });
  const rd = usePaged<{ items: Readiness[] }>([slug, "idea-rd", serviceId], `${base}/readiness-evaluations?service_id=${serviceId}`);
  const pl = useQuery({ queryKey: [slug, "idea-pl", serviceId], queryFn: () => api.get<{ items: Pipeline[] }>(`${base}/pipelines?service_id=${serviceId}`) });
  const last = rd.data?.items[0];
  return (
    <Card title="Launch" subtitle={dv.data ? `Next: ${dv.data.next}` : "CI/CD, deployment and readiness of the product's service."}>
      {dv.isPending ? <Spinner /> : dv.error ? <ErrorBox error={dv.error} /> : (
        <div className="space-y-3 text-[12.5px]">
          <div className="flex flex-wrap gap-2">{dv.data.stages.map((st) => (
            <Badge key={st.stage} tone={st.state === "current" ? "success" : st.state === "blocked" ? "danger" : st.state === "ready" ? "info" : "neutral"} title={st.explanation}>
              {st.stage}: {st.state}{st.running_version ? ` (${st.running_version})` : ""}
            </Badge>
          ))}</div>
          <div className="text-ink-400">CI pipelines: {(pl.data?.items ?? []).map((p) => `${p.name} (${p.provider})`).join(", ") || "none connected yet"}</div>
          <div className="text-ink-400">Readiness: {last ? <><Badge tone={last.verdict === "ready" ? "success" : "warning"}>{last.profile} {last.verdict}</Badge> {last.passed}/{last.total}{last.blocking.length ? ` · blocking: ${last.blocking.join(", ")}` : ""}</> : "not evaluated yet"}</div>
          {constraints.budget_monthly ? <div className="text-ink-400">Budget: {constraints.budget_monthly} {constraints.currency} per month; set it as a budget under <Link className="text-aether-300 hover:underline" to={`/orgs/${slug}/costs`}>Costs</Link>.</div> : null}
        </div>
      )}
    </Card>
  );
}
