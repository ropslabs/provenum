import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "./api";
import { Logo } from "./App";

export function Login() {
  const queries = useQueryClient();
  const [name, setName] = useState("admin");
  const [password, setPassword] = useState("");
  const login = useMutation({
    mutationFn: () => api("/api/v1/session", { method: "POST", body: { name, password } }),
    onSuccess: () => queries.invalidateQueries(),
  });
  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          login.mutate();
        }}
        className="w-full max-w-sm space-y-4 rounded-xl border border-line bg-white p-6"
      >
        <h1 className="flex items-center gap-2 text-xl font-semibold">
          <Logo />
          Log in to Provenum
        </h1>
        <label className="block space-y-1 text-sm">
          <span>User name</span>
          <input
            className="w-full rounded-lg border border-line bg-white px-3 py-2 focus-visible:outline-2 focus-visible:outline-brand"
            autoComplete="username"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
        </label>
        <label className="block space-y-1 text-sm">
          <span>Password</span>
          <input
            className="w-full rounded-lg border border-line bg-white px-3 py-2 focus-visible:outline-2 focus-visible:outline-brand"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            autoFocus
          />
        </label>
        {login.isError && (
          <p role="alert" className="text-sm text-p0-ink">
            {login.error.message}
          </p>
        )}
        <button
          type="submit"
          disabled={login.isPending}
          className="w-full rounded-lg bg-brand px-3 py-2.5 text-sm font-semibold text-white hover:bg-brand-strong disabled:opacity-60"
        >
          {login.isPending ? "Logging in…" : "Log in"}
        </button>
      </form>
    </div>
  );
}
