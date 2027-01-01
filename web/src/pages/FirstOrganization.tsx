import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { Org } from "@/lib/types";
import { Button, Card, ErrorBox } from "@/components/ui";

const slugOf = (name: string) => name.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);

/** Shown to someone who belongs to no organization yet. */
export function FirstOrganization() {
  const { me, logout } = useAuth();
  const [name, setName] = useState("");
  const [slug, setSlug] = useState<string | null>(null);
  const id = slug ?? slugOf(name);
  const create = useMutation({
    mutationFn: () => api.post<Org>("/orgs", { slug: id, name: name.trim() }),
    // A full load reads the new membership and its permissions.
    onSuccess: () => window.location.assign(`/orgs/${encodeURIComponent(id)}`),
  });
  return (
    <div className="aurora grid min-h-dvh place-items-center p-4">
      <div className="w-full max-w-md">
        {me?.user.platform_admin ? (
          <Card title="Create your organization" subtitle="You become its owner and can add people later.">
            <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
              <label className="block"><span className="label">Name</span><input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={100} autoFocus /></label>
              <label className="block"><span className="label">Short name in addresses</span><input className="input font-mono" value={id} onChange={(e) => setSlug(e.target.value)} /></label>
              {create.error && <ErrorBox error={create.error} />}
              <Button variant="primary" type="submit" loading={create.isPending} disabled={!name.trim() || !id}>Create organization</Button>
            </form>
          </Card>
        ) : (
          <Card title="You are not in an organization yet" subtitle="Ask an owner or admin of your organization to add you as a member, then sign in again.">
            <Button onClick={() => void logout()}>Sign out</Button>
          </Card>
        )}
      </div>
    </div>
  );
}
