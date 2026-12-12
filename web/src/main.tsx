import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "react-router";
import { Toaster } from "sonner";
import { ApiError } from "./lib/api";
import { AuthProvider } from "./lib/auth";
import { I18nProvider } from "./lib/i18n";
import { router } from "./router";
import "@xyflow/react/dist/style.css";
import "./index.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      refetchOnWindowFocus: true,
      retry: (n, e) => !(e instanceof ApiError && e.status < 500) && n < 2,
    },
  },
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <I18nProvider>
      <AuthProvider>
        <RouterProvider router={router} />
        <Toaster theme="dark" position="bottom-right" richColors closeButton toastOptions={{ className: "!bg-ink-850 !border-white/10" }} />
      </AuthProvider>
      </I18nProvider>
    </QueryClientProvider>
  </StrictMode>,
);
