import "@fontsource-variable/inter";
import "@fontsource-variable/space-grotesk";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { isUnauthenticated } from "./api";
import { App } from "./App";
import "./index.css";

const queries = new QueryClient({
  defaultOptions: {
    queries: {
      // Not logged in is an answer, not a failure to retry.
      retry: (count, err) => !isUnauthenticated(err) && count < 2,
      refetchInterval: 30_000,
      refetchOnWindowFocus: true,
    },
  },
});

const root = document.getElementById("root");
if (root) {
  createRoot(root).render(
    <StrictMode>
      <QueryClientProvider client={queries}>
        <App />
      </QueryClientProvider>
    </StrictMode>,
  );
}
