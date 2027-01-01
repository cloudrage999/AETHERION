import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, setUnauthorizedHandler, tokenStore } from "./api";
import type { LoginResponse, Me } from "./types";

interface AuthState {
  me: Me | undefined;
  loading: boolean;
  authenticated: boolean;
  login: (email: string, password: string, remember: boolean, code?: string) => Promise<LoginResponse>;
  loginWithToken: (token: string, remember: boolean) => Promise<void>;
  logout: () => Promise<void>;
  can: (orgId: string | undefined, perm: string) => boolean;
}

const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const [hasToken, setHasToken] = useState(() => !!tokenStore.get());

  const meQ = useQuery({
    queryKey: ["me"],
    queryFn: () => api.get<Me>("/me"),
    enabled: hasToken,
    retry: false,
    staleTime: 60_000,
  });

  const reset = useCallback(() => {
    tokenStore.clear();
    setHasToken(false);
    qc.clear();
  }, [qc]);

  useEffect(() => setUnauthorizedHandler(reset), [reset]);

  const value = useMemo<AuthState>(
    () => ({
      me: meQ.data,
      loading: hasToken && meQ.isPending,
      authenticated: hasToken && !!meQ.data,
      async login(email, password, remember, code) {
        const r = await api.post<LoginResponse>("/auth/login", { email, password, ...(code && { code }) });
        tokenStore.set(r.token, remember);
        setHasToken(true);
        await qc.invalidateQueries({ queryKey: ["me"] });
        return r;
      },
      async loginWithToken(token, remember) {
        tokenStore.set(token, remember);
        setHasToken(true);
        try {
          await qc.fetchQuery({ queryKey: ["me"], queryFn: () => api.get<Me>("/me") });
        } catch (e) {
          reset();
          throw e;
        }
      },
      async logout() {
        try {
          await api.post("/auth/logout");
        } catch {
          /* token may already be invalid */
        }
        reset();
      },
      can(orgId, perm) {
        if (!orgId || !meQ.data) return false;
        return (meQ.data.permissions[orgId] ?? []).includes(perm);
      },
    }),
    [meQ.data, meQ.isPending, hasToken, qc, reset],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}
