import { Puzzle } from "lucide-react";
import { useState } from "react";
import { Empty, ErrorBox, PageHeader, Spinner, Tabs } from "@/components/ui";
import { ExtensionPage, useContributions } from "@/components/ExtensionPage";

export default function ExtensionsPage() {
  const q = useContributions();
  const pages = (q.data?.items ?? []).flatMap((c) => c.pages.filter((p) => p.placement === "navigation").map((p) => ({ c, p, key: `${c.install_id}/${p.id}` })));
  const [sel, setSel] = useState<string>();
  const cur = pages.find((x) => x.key === sel) ?? pages[0];
  return (
    <div className="space-y-6">
      <PageHeader icon={<Puzzle className="size-5" />} title="Extension pages"
        subtitle="Pages that installed extensions declare. The console draws them with its own components; extensions never send markup or scripts, and every form runs the extension in its sandbox." />
      {q.isPending ? <Spinner /> : q.error ? <ErrorBox error={q.error} /> : pages.length === 0 ? (
        <Empty icon={<Puzzle className="size-5" />} title="No extension pages">Install an extension whose manifest has a ui section.</Empty>
      ) : (
        <>
          <Tabs value={cur.key} onChange={setSel} tabs={pages.map((x) => ({ id: x.key, label: x.p.title }))} />
          <ExtensionPage key={cur.key} c={cur.c} page={cur.p} />
        </>
      )}
    </div>
  );
}
