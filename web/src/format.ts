// Small display helpers.

export const priorityLabel = (p: number) => `P${p}`;

// Priority styles after the design: a soft pill, a coloured left edge on
// queue rows, a strong colour for counts. Text, not colour alone, carries
// the meaning (the label is always shown).
const priorities = [
  { pill: "bg-p0-soft text-p0-ink", edge: "border-l-p0", count: "text-p0-ink" },
  { pill: "bg-p1-soft text-p1-ink", edge: "border-l-p1", count: "text-p1-ink" },
  { pill: "bg-p2-soft text-p2-ink", edge: "border-l-p2", count: "text-ink" },
  { pill: "bg-p3-soft text-p3-ink", edge: "border-l-p3", count: "text-ink" },
];

const lowest = { pill: "bg-p3-soft text-p3-ink", edge: "border-l-p3", count: "text-ink" };

export const priorityStyle = (p: number) => priorities[p] ?? lowest;

export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

// "4 min ago", "2 h ago", "3 days ago", from an RFC 3339 time.
export function ago(iso: string | undefined, now = Date.now()): string {
  if (!iso) return "never";
  const s = Math.round((now - Date.parse(iso)) / 1000);
  if (!Number.isFinite(s)) return iso;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${plural(Math.floor(s / 86400), "day")} ago`;
}

// "Thursday, 10 December".
export function today(now = new Date()): string {
  const weekday = now.toLocaleDateString("en-GB", { weekday: "long" });
  const date = now.toLocaleDateString("en-GB", { day: "numeric", month: "long" });
  return `${weekday}, ${date}`;
}

// The first names of a list, then "and N more".
export function names(list: string[], max = 3): string {
  if (list.length <= max) return list.join(", ");
  return `${list.slice(0, max).join(", ")} and ${list.length - max} more`;
}
