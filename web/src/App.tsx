import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, isUnauthenticated } from "./api";
import { ActionQueue } from "./ActionQueue";
import { Login } from "./Login";
import { SummaryPanel } from "./Summary";
import type { WhoAmI } from "./types";

export function App() {
  const who = useQuery({ queryKey: ["whoami"], queryFn: () => api<WhoAmI>("/api/v1/whoami"), refetchInterval: false });

  if (who.isPending) {
    return <Shell />;
  }
  if (who.isError) {
    if (isUnauthenticated(who.error)) {
      return <Login />;
    }
    return (
      <Shell>
        <Problem message={`The server did not answer: ${who.error.message}`} />
      </Shell>
    );
  }
  return (
    <Shell user={who.data.user?.name}>
      <Home />
    </Shell>
  );
}

// Home answers "what do I do today and why?" without a click: the summary
// (level 0) and the action queue (level 1).
function Home() {
  return (
    <div className="space-y-8">
      <SummaryPanel />
      <ActionQueue />
    </div>
  );
}

function Shell({ user, children }: { user?: string; children?: React.ReactNode }) {
  const queries = useQueryClient();
  const logout = useMutation({
    mutationFn: () => api<void>("/api/v1/session", { method: "DELETE" }),
    onSettled: () => queries.clear(),
  });
  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <header className="border-b border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3">
          <span className="text-lg font-semibold tracking-tight">Provenum</span>
          {user && (
            <div className="flex items-center gap-3 text-sm text-slate-600 dark:text-slate-400">
              <span>{user}</span>
              <button
                type="button"
                onClick={() => logout.mutate()}
                className="rounded-md border border-slate-300 px-2 py-1 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-sky-500 dark:border-slate-700 dark:hover:bg-slate-800"
              >
                Log out
              </button>
            </div>
          )}
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-6">{children}</main>
    </div>
  );
}

export function Problem({ message }: { message: string }) {
  return (
    <p role="alert" className="rounded-md border border-red-300 bg-red-50 p-3 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200">
      {message}
    </p>
  );
}
