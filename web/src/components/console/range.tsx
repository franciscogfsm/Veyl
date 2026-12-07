"use client";

import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ArrowLeft, ArrowRight, Check, ChevronDown } from "@/components/brand/icons";
import { Button, cx } from "@/components/ui/primitives";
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

// Store calendar days and times as wall-clock strings in the viewer's chosen zone.
const toInput = (d: Date) => {
  const z = localTimes() ? new Date(d.getTime() - d.getTimezoneOffset() * 60_000) : d;
  return z.toISOString().slice(0, 16);
};
const calendarDate = (day: string) => new Date(`${day}T00:00:00Z`);
const dayKey = (date: Date) => date.toISOString().slice(0, 10);
const monthFormat = new Intl.DateTimeFormat("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });
const shortDay = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const fullDay = new Intl.DateTimeFormat("en-GB", { dateStyle: "full", timeZone: "UTC" });
const weekdays = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];
const dayOffsets: Record<string, number> = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7 };

function parseTime(value: string) {
  if (!/T(?:[01]\d|2[0-3]):[0-5]\d$/.test(value)) return undefined;
  const date = new Date(localTimes() ? value : `${value}Z`);
  return Number.isFinite(date.getTime()) && toInput(date) === value ? date : undefined;
}

/** Preset periods plus a custom from/to with date and time. */
export function RangePicker({ id, value, onChange, now, keys }: { id: string; value: Range; onChange: (r: Range) => void; now: Date; keys: RangeKey[] }) {
  const [open, setOpen] = useState(false);
  const [custom, setCustom] = useState<Range>();
  const picker = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const outside = (event: PointerEvent) => {
      if (!picker.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", outside);
    return () => document.removeEventListener("pointerdown", outside);
  }, [open]);

  const closeCustom = () => {
    setCustom(undefined);
    trigger.current?.focus();
  };
  const summary = value.key === "custom" ? `${shortDay.format(calendarDate(toInput(value.from).slice(0, 10)))} – ${shortDay.format(calendarDate(toInput(value.to).slice(0, 10)))}` : LABELS[value.key];

  return (
    <div ref={picker} className="relative max-w-full" onBlur={(event) => {
      if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
    }} onKeyDown={(event) => {
      if (event.key === "Escape" && open) {
        event.preventDefault();
        setOpen(false);
        trigger.current?.focus();
      }
    }}>
      <button ref={trigger} id={id} type="button" aria-label={`Period: ${summary}`} aria-expanded={open} aria-controls={open ? `${id}-periods` : undefined} onClick={() => setOpen(!open)} className="flex h-8 min-w-40 cursor-pointer items-center gap-2 rounded-lg border border-line-2 bg-[var(--workspace-surface)] px-2.5 text-[12.5px] font-medium text-fg transition-colors hover:bg-accent-soft aria-expanded:bg-accent-soft">
        <span className="truncate">{summary}</span>
        <ChevronDown aria-hidden="true" className={cx("ml-auto size-3.5 shrink-0 text-fg-3 motion-safe:transition-transform", open && "rotate-180")} />
      </button>
      {open && (
        <div id={`${id}-periods`} role="group" aria-label="Periods" className="absolute top-full left-0 z-30 mt-1.5 max-h-[50dvh] w-full space-y-0.5 overflow-y-auto rounded-xl border border-line-2 bg-[var(--workspace-surface)] p-1.5 shadow-lg">
          {keys.map((key) => (
            <button type="button" key={key} aria-current={key === value.key || undefined} aria-haspopup={key === "custom" ? "dialog" : undefined} onClick={() => {
              setOpen(false);
              trigger.current?.focus();
              const next = rangeFor(key, now, value);
              if (key === "custom") setCustom(next);
              else onChange(next);
            }} className={cx("flex h-8 w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2 text-left text-[12.5px] text-fg-2 hover:bg-accent-soft hover:text-fg", key === value.key && "bg-accent-soft font-medium text-fg")}>
              {key === "custom" ? "Custom range…" : LABELS[key]}
              {key === value.key && <Check aria-hidden="true" className="size-3.5 shrink-0 text-veyl" />}
            </button>
          ))}
        </div>
      )}
      {custom && (
        <CustomRange id={`${id}-custom`} initial={custom} today={toInput(now).slice(0, 10)} onClose={closeCustom} onApply={(range) => {
          onChange(range);
          closeCustom();
        }} />
      )}
    </div>
  );
}

function CustomRange({ id, initial, today, onClose, onApply }: { id: string; initial: Range; today: string; onClose: () => void; onApply: (range: Range) => void }) {
  const [draft, setDraft] = useState(() => ({ from: toInput(initial.from), to: toInput(initial.to) }));
  const [edge, setEdge] = useState<"from" | "to">("from");
  const [cursor, setCursor] = useState(() => draft.from.slice(0, 10));
  const dialog = useRef<HTMLDialogElement>(null);
  const focusDay = useRef(false);
  useEffect(() => { dialog.current?.showModal(); }, []);
  useLayoutEffect(() => {
    if (!focusDay.current) return;
    focusDay.current = false;
    dialog.current?.querySelector<HTMLButtonElement>(`[data-day="${cursor}"]`)?.focus();
  }, [cursor]);

  const month = calendarDate(`${cursor.slice(0, 7)}-01`);
  const year = month.getUTCFullYear(), monthIndex = month.getUTCMonth();
  const offset = (month.getUTCDay() + 6) % 7;
  const dayCount = new Date(Date.UTC(year, monthIndex + 1, 0)).getUTCDate();
  const fromDay = draft.from.slice(0, 10), toDay = draft.to.slice(0, 10);
  const from = parseTime(draft.from), to = parseTime(draft.to);
  const error = !from || !to ? "Enter valid times in HH:MM." : from >= to ? "The end must be after the start." : undefined;
  const dismiss = () => {
    dialog.current?.close();
    onClose();
  };

  return (
    <dialog ref={dialog} aria-labelledby={`${id}-title`} onCancel={(event) => { event.preventDefault(); dismiss(); }} onClick={(event) => {
      if (event.target === event.currentTarget) dismiss();
    }} className="fixed inset-0 m-auto max-h-[calc(100dvh-2rem)] w-[calc(100%-2rem)] max-w-[25rem] overflow-auto rounded-2xl border border-line-2 bg-[var(--workspace-surface)] text-fg shadow-xl backdrop:bg-black/35 backdrop:backdrop-blur-[2px]">
      <form className="space-y-4 p-4 sm:p-5" onSubmit={(event) => {
        event.preventDefault();
        if (from && to && !error) {
          dialog.current?.close();
          onApply({ key: "custom", from, to });
        }
      }}>
        <div className="flex items-center justify-between gap-2">
          <h2 id={`${id}-title`} className="text-[16px] font-semibold">Custom date range</h2>
          <span className="text-[11px] text-fg-3">{localTimes() ? "Local time" : "UTC"}</span>
        </div>
        <div className="grid grid-cols-2 gap-2">
          {(["from", "to"] as const).map((part) => {
            const label = part === "from" ? "Start" : "End";
            return (
              <div key={part} className={cx("min-w-0 overflow-hidden rounded-xl border border-line-2", part === edge && "border-steel")}>
                <button type="button" aria-pressed={part === edge} className="block w-full cursor-pointer px-2.5 py-2 text-left hover:bg-accent-soft focus-visible:outline-offset-[-2px]!" onClick={() => { setEdge(part); setCursor(draft[part].slice(0, 10)); }}>
                  <span className="block text-[11px] text-fg-3">{label} date</span>
                  <span className="block truncate text-[13px] font-medium">{shortDay.format(calendarDate(draft[part].slice(0, 10)))}</span>
                </button>
                <input type="text" aria-label={`${label} time (HH:MM)`} placeholder="HH:MM" maxLength={5} value={draft[part].slice(11)} onChange={(event) => {
                  setDraft({ ...draft, [part]: `${draft[part].slice(0, 10)}T${event.target.value}` });
                }} className="block h-8 w-full border-t border-line bg-transparent px-2.5 font-mono text-[12px] text-fg-2 focus-visible:outline-offset-[-2px]!" />
              </div>
            );
          })}
        </div>
        <div>
          <div className="mb-1 flex items-center justify-between">
            <Button type="button" variant="ghost" size="sm" aria-label="Previous month" onClick={() => setCursor(dayKey(new Date(Date.UTC(year, monthIndex - 1, 1))))}><ArrowLeft aria-hidden="true" className="size-4" /></Button>
            <p aria-live="polite" className="text-[13px] font-semibold">{monthFormat.format(month)}</p>
            <Button type="button" variant="ghost" size="sm" aria-label="Next month" onClick={() => setCursor(dayKey(new Date(Date.UTC(year, monthIndex + 1, 1))))}><ArrowRight aria-hidden="true" className="size-4" /></Button>
          </div>
          <div role="group" aria-label={edge === "from" ? "Choose start date" : "Choose end date"} className="grid grid-cols-7 gap-y-0.5 text-center">
            {weekdays.map((day) => <span aria-hidden="true" key={day} className="py-1 text-[11px] text-fg-3">{day}</span>)}
            {Array.from({ length: offset }, (_, i) => <span aria-hidden="true" key={`empty-${i}`} />)}
            {Array.from({ length: dayCount }, (_, i) => {
              const date = new Date(Date.UTC(year, monthIndex, i + 1));
              const day = dayKey(date);
              const start = day === fromDay, end = day === toDay;
              return (
                <div key={day} className={cx(day >= fromDay && day <= toDay && "bg-accent-soft", start && "rounded-l-lg", end && "rounded-r-lg")}>
                  <button type="button" data-day={day} aria-label={fullDay.format(date)} aria-pressed={start || end} aria-current={day === today ? "date" : undefined} tabIndex={day === cursor ? 0 : -1} onClick={() => {
                    setCursor(day);
                    if (edge === "from") {
                      setDraft({ from: day + draft.from.slice(10), to: (day > toDay ? day : toDay) + draft.to.slice(10) });
                      setEdge("to");
                    } else {
                      setDraft({ from: (day < fromDay ? day : fromDay) + draft.from.slice(10), to: day + draft.to.slice(10) });
                    }
                  }} onKeyDown={(event) => {
                    const step = dayOffsets[event.key];
                    if (typeof step !== "number") return;
                    event.preventDefault();
                    date.setUTCDate(date.getUTCDate() + step);
                    focusDay.current = true;
                    setCursor(dayKey(date));
                  }} className={cx("h-8 w-full cursor-pointer rounded-lg text-[12px] tabular-nums", start || end ? "bg-fg font-semibold text-bg" : "hover:bg-line", day === today && !start && !end && "font-semibold text-veyl")}>
                    {i + 1}
                  </button>
                </div>
              );
            })}
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-line pt-3">
          {error && <p role="status" className="mr-auto text-[11px] text-ember">{error}</p>}
          <Button type="button" variant="ghost" onClick={dismiss}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={!!error}>Apply range</Button>
        </div>
      </form>
    </dialog>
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
