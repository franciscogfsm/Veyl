"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/console";
import { localTimes } from "@/lib/format";

export type RangeKey = "1h" | "today" | "yesterday" | "7d" | "30d" | "month" | "lastmonth" | "year" | "custom";
export type Range = { key: RangeKey; from: Date; to: Date };

const LABELS: Record<RangeKey, string> = {
  "1h": "Last hour", today: "Today", yesterday: "Yesterday", "7d": "Last 7 days", "30d": "Last 30 days",
  month: "This month", lastmonth: "Last month", year: "Last 12 months", custom: "Custom…",
};

/** Start of the day or month in the viewer's chosen zone (UTC unless they picked local in Settings). */
function startOf(d: Date, unit: "day" | "month", back = 0) {
  const loc = localTimes();
  const y = loc ? d.getFullYear() : d.getUTCFullYear(), m = loc ? d.getMonth() : d.getUTCMonth(), day = loc ? d.getDate() : d.getUTCDate();
  const args: [number, number, number] = unit === "day" ? [y, m, day - back] : [y, m - back, 1];
  return loc ? new Date(...args) : new Date(Date.UTC(...args));
}

export function rangeFor(key: RangeKey, now: Date, custom?: { from: Date; to: Date }): Range {
  const H = 3_600_000, D = 24 * H;
  switch (key) {
    case "1h": return { key, from: new Date(now.getTime() - H), to: now };
    case "today": return { key, from: startOf(now, "day"), to: now };
    case "yesterday": return { key, from: startOf(now, "day", 1), to: startOf(now, "day") };
    case "7d": return { key, from: new Date(now.getTime() - 7 * D), to: now };
    case "month": return { key, from: startOf(now, "month"), to: now };
    case "lastmonth": return { key, from: startOf(now, "month", 1), to: startOf(now, "month") };
    case "year": return { key, from: new Date(now.getTime() - 365 * D), to: now };
    case "custom": return { key, ...(custom ?? { from: new Date(now.getTime() - D), to: now }) };
    default: return { key: "30d", from: new Date(now.getTime() - 30 * D), to: now };
  }
}

// datetime-local wants "YYYY-MM-DDTHH:mm" in the zone the viewer reads times in.
const toInput = (d: Date) => {
  const z = localTimes() ? new Date(d.getTime() - d.getTimezoneOffset() * 60_000) : d;
  return z.toISOString().slice(0, 16);
};
const fromInput = (v: string) => new Date(localTimes() ? v : v + "Z");

const field = "h-8 rounded-[10px] bg-transparent px-2 text-[12.5px] text-fg ring-1 ring-line-2 outline-none focus:ring-steel";

/** Preset periods plus a custom from/to with date and time. */
export function RangePicker({ id, value, onChange, now, keys }: { id: string; value: Range; onChange: (r: Range) => void; now: Date; keys: RangeKey[] }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <select id={id} aria-label="Period" value={value.key} onChange={(e) => onChange(rangeFor(e.target.value as RangeKey, now, value))} className={field}>
        {keys.map((k) => <option key={k} value={k}>{LABELS[k]}</option>)}
      </select>
      {value.key === "custom" && (
        <>
          <input id={id + "-from"} type="datetime-local" aria-label="From" value={toInput(value.from)} max={toInput(value.to)}
            onChange={(e) => e.target.value && onChange({ ...value, from: fromInput(e.target.value) })} className={field} />
          <span className="text-[12px] text-fg-3">to</span>
          <input id={id + "-to"} type="datetime-local" aria-label="To" value={toInput(value.to)} min={toInput(value.from)}
            onChange={(e) => e.target.value && onChange({ ...value, to: fromInput(e.target.value) })} className={field} />
        </>
      )}
    </div>
  );
}

/** Fetches stored history for a period; path undefined = use the live data instead. */
export function useHistory<T>(path: string | undefined) {
  const [state, setState] = useState<{ path?: string; data?: T; error?: string }>({});
  useEffect(() => {
    if (!path) return;
    let live = true;
    api<T>(path).then(
      (data) => live && setState({ path, data }),
      (e) => live && setState({ path, error: e instanceof Error ? e.message : String(e) }),
    );
    return () => { live = false; };
  }, [path]);
  const fresh = state.path === path;
  return { data: fresh ? state.data : undefined, error: fresh ? state.error : undefined, loading: !!path && !fresh };
}

export const rangeQuery = (r: Range) => `from=${encodeURIComponent(r.from.toISOString())}&to=${encodeURIComponent(r.to.toISOString())}`;
