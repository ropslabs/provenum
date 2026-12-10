// Small display helpers.

export const priorityLabel = (p: number) => `P${p}`;

// Priority colours: P0 red to P3 grey. Text, not colour alone, carries the
// meaning (the label is always shown).
export const priorityClass = (p: number) =>
  [
    "bg-red-600 text-white",
    "bg-orange-500 text-white",
    "bg-amber-300 text-amber-950",
    "bg-slate-300 text-slate-900 dark:bg-slate-600 dark:text-slate-100",
  ][p] ?? "bg-slate-300 text-slate-900";

export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

// "3 minutes ago", from an RFC 3339 time.
export function ago(iso: string | undefined, now = Date.now()): string {
  if (!iso) return "never";
  const s = Math.round((now - Date.parse(iso)) / 1000);
  if (!Number.isFinite(s)) return iso;
  if (s < 60) return "just now";
  const units: [number, string][] = [
    [60, "minute"],
    [3600, "hour"],
    [86400, "day"],
  ];
  let out = "";
  for (const [secs, name] of units) {
    if (s >= secs) out = `${plural(Math.floor(s / secs), name)} ago`;
  }
  return out;
}

// The first names of a list, then "and N more".
export function names(list: string[], max = 3): string {
  if (list.length <= max) return list.join(", ");
  return `${list.slice(0, max).join(", ")} and ${list.length - max} more`;
}
