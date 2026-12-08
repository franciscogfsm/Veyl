"use client";

import { AnimatePresence, motion } from "motion/react";
import Link from "next/link";
import { useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from "react";
import { ArrowRight, RotateCcw, Sparkles, X } from "@/components/brand/icons";
import { Button, Panel, cx } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { api, useConsole } from "@/lib/console";
import type { Incident } from "@/lib/types";

/* The AI explains and answers; it never blocks or unblocks. Its key lives encrypted in the engine. */

type CacheStats = { calls: number; hits: number; spent: number; saved: number; tokensOut: number };
type AIConfig = { configured: boolean; model: string; defaultModel: string; cache?: CacheStats };
type Answer = { text: string; model: string; cached?: boolean; usage: { promptTokens: number; completionTokens: number; cost: number } };

// One shared copy of the AI settings, so the chat, the incident panel and Settings agree.
type ConfigState = { config?: AIConfig; error?: string };
const initialConfigState: ConfigState = {};
let configState = initialConfigState;
const subs = new Set<() => void>();
const publishConfig = (state: ConfigState) => { configState = state; subs.forEach((f) => f()); };
const setConfig = (c: AIConfig) => publishConfig({ config: c });
let loading = false;
function loadAIConfig() {
  if (loading) return;
  loading = true;
  const previous = configState;
  publishConfig({ config: previous.config });
  const pending = configState;
  void api<AIConfig>("/api/v1/ai").then(
    (c) => { if (configState === pending) setConfig(c); },
    (e) => { if (configState === pending) publishConfig({ error: e instanceof Error ? e.message : String(e) }); },
  ).finally(() => { loading = false; });
}

function useAIConfig(live: boolean) {
  const state = useSyncExternalStore((f) => { subs.add(f); return () => subs.delete(f); }, () => configState, () => initialConfigState);
  useEffect(() => {
    if (live && !configState.config && !configState.error) loadAIConfig();
  }, [live]);
  return state;
}

const tokenCount = ({ promptTokens, completionTokens }: Answer["usage"]) => `${(promptTokens + completionTokens).toLocaleString("en-US")} tokens`;
const usd = (v: number) => `$${v < 0.001 ? v.toFixed(5) : v.toFixed(4)}`;
const cost = (a: Answer) => (a.cached ? "Saved answer · no cost" : `${tokenCount(a.usage)}${a.usage.cost ? ` · ${usd(a.usage.cost)}` : ""}`);

/** Model text: section headings, **bold**, and [[inc_…]] / [[approvals]] / [[settings]] turned into buttons. Words fade in. */
function AIText({ text, onNavigate }: { text: string; onNavigate?: () => void }) {
  const c = useConsole();
  const headings = /^(what happened|who it looks like|what to do)[:.]?$/i;
  let word = 0;
  const words = (s: string) =>
    s.split(/(\*\*[^*]+\*\*|\s+)/).filter(Boolean).map((w, i) => {
      if (/^\s+$/.test(w)) return w;
      const bold = w.startsWith("**");
      const d = Math.min(word++ * 0.012, 1.2);
      return <motion.span key={i} initial={{ opacity: 0, filter: "blur(3px)" }} animate={{ opacity: 1, filter: "blur(0px)" }} transition={{ delay: d, duration: 0.25 }} className={bold ? "font-semibold text-fg" : undefined}>{bold ? w.slice(2, -2) : w}</motion.span>;
    });
  const action = (tok: string, k: number): ReactNode => {
    const to = tok === "approvals" ? ["/mitigations", "Review blocks waiting for approval"] : tok === "settings" ? ["/settings", "Open settings"] : tok.startsWith("inc_") ? [`/incidents/${tok}`, `Open incident ${tok.slice(4, 10)}`] : null;
    if (!to) return null;
    // Appear in reading order, after the words before it have faded in.
    return (
      <motion.span key={k} initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: Math.min(word++ * 0.012, 1.2), duration: 0.25 }}>
      <Link href={c.base + to[0]} data-next-navigation onClick={onNavigate} className="mx-0.5 inline-flex items-center gap-1 rounded-full bg-accent-soft px-2 py-0.5 align-baseline text-[12px] font-medium text-fg ring-1 ring-line-2 transition-colors hover:ring-steel">
        {to[1]} <ArrowRight className="size-3" />
      </Link>
      </motion.span>
    );
  };
  return (
    <div className="space-y-1.5 text-[13px] leading-relaxed text-fg-2">
      {text.replace(/^#+\s*/gm, "").split(/\n+/).map((line, li) => {
        const t = line.trim().replace(/^\*\*(.+)\*\*$/, "$1");
        if (headings.test(t)) return <h3 key={li} className="pt-1.5 text-[11px] font-semibold tracking-[0.08em] text-fg-3 uppercase first:pt-0">{t.replace(/[:.]$/, "")}</h3>;
        const bullet = /^[-•*]\s+/.test(t);
        return (
          <p key={li} className={cx(bullet && "relative pl-3.5 before:absolute before:left-0 before:text-fg-3 before:content-['•']")}>
            {t.replace(/^[-•*]\s+/, "").split(/\[\[([a-z0-9_]+)\]\]/i).map((part, k) => (k % 2 ? action(part, k) : <span key={k}>{words(part)}</span>))}
          </p>
        );
      })}
    </div>
  );
}

function Thinking({ label }: { label: string }) {
  return (
    <div className="flex items-center gap-2.5 py-1 text-[12.5px] text-fg-3" role="status">
      <span className="flex gap-1">
        {[0, 1, 2].map((i) => <motion.span key={i} className="size-1.5 rounded-full bg-veyl" animate={{ opacity: [0.25, 1, 0.25], y: [0, -2, 0] }} transition={{ duration: 0.9, repeat: Infinity, delay: i * 0.15 }} />)}
      </span>
      <span className="ai-shimmer">{label}</span>
    </div>
  );
}

type Story = { headline: string; happened: string; who: string; exposed: string; next?: string };
type Explained = { story: Story; model: string; cached?: boolean; usage: Answer["usage"] };

type StoryState = { status: "loading" } | { status: "ready"; result: Explained } | { status: "error"; message: string };
// Keep the explanation and any pending request across incident page mounts in this tab.
const storyStates = new Map<string, StoryState>();
const storySubscribers = new Set<() => void>();

function subscribeToStories(listener: () => void) {
  storySubscribers.add(listener);
  return () => { storySubscribers.delete(listener); };
}

function publishStory(key: string, state: StoryState) {
  storyStates.set(key, state);
  storySubscribers.forEach((listener) => listener());
}

function loadStory(key: string, id: string, retry = false) {
  const cached = storyStates.get(key);
  if (cached?.status === "loading" || (cached && !retry)) return;

  publishStory(key, { status: "loading" });
  void api<Explained>(`/api/v1/incidents/${id}/explain${retry ? "?fresh=1" : ""}`, { method: "POST" }).then(
    (result) => publishStory(key, { status: "ready", result }),
    (error) => publishStory(key, { status: "error", message: error instanceof Error ? error.message : String(error) }),
  );
}

function Words({ text, delay = 0 }: { text: string; delay?: number }) {
  return (
    <>
      {text.split(/(\s+)/).map((w, i) =>
        /^\s+$/.test(w) ? w : <motion.span key={i} initial={{ opacity: 0, filter: "blur(4px)" }} animate={{ opacity: 1, filter: "blur(0px)" }} transition={{ delay: delay + Math.min(i * 0.012, 0.9), duration: 0.3 }}>{w}</motion.span>,
      )}
    </>
  );
}

const sections: [keyof Story, string][] = [["happened", "What happened"], ["who", "Who it looks like"], ["exposed", "Was anything exposed"], ["next", "What it would try next"]];

/** The AI's read of an incident, reused across visits for the same verdict and model. */
export function IncidentStory({ inc }: { inc: Incident }) {
  const c = useConsole();
  const live = c.kind === "live";
  const { config: cfg } = useAIConfig(live);
  const ready = live && !!cfg?.configured;
  const { id } = inc;
  // Same inputs as the engine's cache key: counts and score changes don't trigger a new request.
  const storyKey = JSON.stringify([inc.tenantId, inc.projectId, id, inc.confidence, inc.delta, inc.recommendMitigation, inc.label ?? "", inc.signals.map((x) => x.id).sort().join(), Object.keys(inc.families).filter((f) => inc.families[f] > 0).sort().join(), inc.origin?.network ?? "", cfg?.model]);
  const state = useSyncExternalStore(subscribeToStories, () => storyStates.get(storyKey), () => undefined);
  useEffect(() => { if (ready) loadStory(storyKey, id); }, [ready, storyKey, id]);
  const loading = ready && (!state || state.status === "loading");
  const res = state?.status === "ready" ? state.result : undefined;
  if (!live || !cfg) return null;

  const s = res?.story;
  return (
    <motion.section aria-labelledby="ai-story" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.35, ease: [0.22, 1, 0.36, 1] }} className={cx("ai-card relative mb-4 overflow-hidden rounded-2xl p-4 ring-1 ring-line-2 sm:p-5", loading && "ai-scan")}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p id="ai-story" className="flex items-center gap-2 text-[11px] font-semibold tracking-[0.1em] text-fg-3 uppercase">
          <span className="ai-orb relative grid size-6 place-items-center rounded-full"><Sparkles className="size-3 text-veyl" /></span>
          Veyl AI read
        </p>
        {ready ? (
          !loading && <Button size="sm" variant="ghost" onClick={() => loadStory(storyKey, id, true)}><RotateCcw className="size-3" /> Try again</Button>
        ) : (
          <ButtonLinkSmall href={c.base + "/settings"}>Add your OpenRouter key</ButtonLinkSmall>
        )}
      </div>

      <AnimatePresence mode="wait" initial={false}>
        {!ready ? (
          <motion.div key="setup" initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="mt-3">
            <p className="text-[18px] font-semibold tracking-[-0.01em] text-balance">Get this incident explained in plain words.</p>
            <p className="mt-1 max-w-[65ch] text-[13px] text-fg-2">Plug in an OpenRouter key to see what the source tried, which tool it resembles, and whether anything was exposed. The IP address is never sent.</p>
          </motion.div>
        ) : loading ? (
          <motion.div key="busy" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="mt-3 space-y-3">
            <Thinking label="Reading the evidence and the requests…" />
            <div className="h-5 w-3/5 skeleton" />
            <div className="grid gap-3 md:grid-cols-3">{[0, 1, 2].map((i) => <div key={i} className="space-y-2"><div className="h-3 w-1/3 skeleton" /><div className="h-3 skeleton" /><div className="h-3 w-4/5 skeleton" /></div>)}</div>
          </motion.div>
        ) : state?.status === "error" ? (
          <motion.p key="err" initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} className="mt-3 text-[13px] text-ember" role="alert">{state.message}</motion.p>
        ) : s ? (
          <motion.div key={s.headline + s.happened} initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="mt-3">
            {s.headline && <h2 className="text-[19px] leading-snug font-semibold tracking-[-0.015em] text-balance sm:text-[21px]"><Words text={s.headline} /></h2>}
            <div className={cx("mt-3 grid gap-x-6 gap-y-3", s.headline && (s.next ? "md:grid-cols-2 xl:grid-cols-4" : "md:grid-cols-3"))}>
              {sections.filter(([k]) => s[k]).map(([k, label], i) => (
                <motion.div key={k} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.15 + i * 0.08 }} className="min-w-0 border-t border-line pt-2">
                  <h3 className="text-[11px] font-semibold tracking-[0.08em] text-fg-3 uppercase">{label}</h3>
                  <p className="mt-1 text-[13px] leading-relaxed text-fg-2"><Words text={String(s[k])} delay={0.2 + i * 0.1} /></p>
                </motion.div>
              ))}
            </div>
            {res && <p className="mt-3 text-[11px] text-fg-3">Written by {res.model} from Veyl&apos;s evidence · {res.cached ? <span className="text-veyl">saved answer, no cost</span> : tokenCount(res.usage)} · It explains the verdict and never changes it.</p>}
          </motion.div>
        ) : null}
      </AnimatePresence>
    </motion.section>
  );
}

function ButtonLinkSmall({ href, children }: { href: string; children: ReactNode }) {
  return <Link href={href} className="inline-flex h-7 items-center gap-1 rounded-[10px] bg-fg px-2.5 text-[12px] font-medium text-bg transition-opacity hover:opacity-90">{children} <ArrowRight className="size-3" /></Link>;
}

const starters = ["How many attacks happened today?", "Where are the attacks coming from?", "Which tools attacked me the most?", "What needs my attention right now?"];
const demoPrompts = ["How many incidents were detected?", "What needs my attention?", "What would Shadow Mode have blocked?"];

function demoReply(question: string, incidents: Incident[]) {
  const prompt = demoPrompts.findIndex((value) => value.toLowerCase().replace(/\?$/, "") === question.toLowerCase().replace(/\?$/, ""));
  if (prompt === 0) {
    const high = incidents.filter((incident) => incident.confidence === "high").length;
    return `The demo has recorded **${incidents.length}** incidents so far, including **${high}** at high confidence.`;
  }
  if (prompt === 1) {
    const open = incidents.filter((incident) => incident.status === "open");
    const highest = open.reduce<Incident | undefined>((top, incident) => !top || incident.score > top.score ? incident : top, undefined);
    if (!highest) return "There are no open incidents in the demo right now.";
    const link = /^inc_[a-z0-9_]+$/i.test(highest.id) ? ` [[${highest.id}]]` : "";
    return `There are **${open.length}** open incidents. The highest-scoring one has a score of **${highest.score}**. ${highest.summary}${link}`;
  }
  if (prompt === 2) {
    const wouldBlock = incidents.filter((incident) => incident.shadow).length;
    return `Shadow Mode has recorded **${wouldBlock}** hypothetical blocking decisions in this demo. You can review them in **Response → Test results**.`;
  }
  return `This preview answers example questions. Try “${demoPrompts[0]}” or use Clear to see all examples.`;
}

type Turn = { role: "user" | "assistant"; content: string; meta?: string; error?: boolean };

/** Floating "Ask Veyl" chat, on every console screen. */
export function AskVeyl() {
  const c = useConsole();
  const demo = c.kind === "demo";
  const toast = useToast();
  const { config: cfg, error: configError } = useAIConfig(c.kind === "live");
  const canAsk = demo ? c.ready : !!cfg?.configured;
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [turns, setTurns] = useState<Turn[]>([]);
  const [busy, setBusy] = useState(false);
  const transcript = useRef<HTMLDivElement>(null);
  const sending = useRef(false);
  const closeButton = useRef<HTMLButtonElement>(null);
  const input = useRef<HTMLTextAreaElement>(null);
  useEffect(() => {
    const list = transcript.current;
    if (open && list) list.scrollTop = list.scrollHeight;
  }, [open, turns, busy]);
  useEffect(() => {
    if (!open) return;
    (input.current ?? closeButton.current)?.focus({ preventScroll: true });
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);
  const ask = async (question: string) => {
    const text = question.trim();
    if (!text || !canAsk || sending.current) return;
    if (demo) {
      const content = demoReply(text, c.incidents);
      setTurns((t) => [...t, { role: "user", content: text }, { role: "assistant", content, meta: "Demo reply · synthetic data" }]);
      setQ("");
      return;
    }
    sending.current = true;
    const history = turns.filter((t, i) => !t.error && !(t.role === "user" && turns[i + 1]?.error)).slice(-4).map(({ role, content }) => ({ role, content }));
    setTurns((t) => [...t, { role: "user", content: text }]);
    setQ(""); setBusy(true);
    try {
      const a = await api<Answer>("/api/v1/ai/ask", { method: "POST", body: JSON.stringify({ question: text, history, project: c.project?.id ?? "" }) });
      setTurns((t) => [...t, { role: "assistant", content: a.text, meta: cost(a) }]);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setTurns((t) => [...t, { role: "assistant", content: msg, error: true }]);
      if (/key/i.test(msg)) toast({ title: "AI assistant", body: msg, tone: "danger" });
    } finally {
      sending.current = false;
      setBusy(false);
    }
  };

  return (
    <>
      <AnimatePresence>
        {!open && (
          <motion.button
            type="button" onClick={() => { if (!demo) loadAIConfig(); setOpen(true); }} aria-label="Ask Veyl"
            initial={{ opacity: 0, scale: 0.8, y: 8 }} animate={{ opacity: 1, scale: 1, y: 0 }} exit={{ opacity: 0, scale: 0.8, y: 8 }} whileHover={{ scale: 1.04 }} whileTap={{ scale: 0.96 }}
            className="ai-orb fixed right-[max(16px,env(safe-area-inset-right,0px))] bottom-[calc(84px+env(safe-area-inset-bottom,0px))] z-40 flex h-11 items-center gap-2 rounded-full pr-4 pl-3 text-[13px] font-medium text-fg lg:right-7 lg:bottom-7"
          >
            <Sparkles className="size-4 text-veyl" /> Ask Veyl
          </motion.button>
        )}
      </AnimatePresence>
      <AnimatePresence>
        {open && (
          <motion.div
            role="dialog" aria-label="Ask Veyl" aria-modal="false"
            initial={{ opacity: 0, y: 24, scale: 0.97 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: 16, scale: 0.98 }} transition={{ type: "spring", stiffness: 420, damping: 34 }}
            style={{ transformOrigin: "bottom right" }}
            className={cx("fixed inset-x-3 bottom-[calc(12px+env(safe-area-inset-bottom,0px))] z-50 flex max-h-[calc(100dvh-24px-env(safe-area-inset-bottom,0px))] flex-col overflow-hidden rounded-[20px] border border-line-2 bg-[var(--workspace-surface)] shadow-[var(--glass-shadow)] sm:inset-x-auto sm:right-[max(16px,env(safe-area-inset-right,0px))] sm:w-[min(400px,calc(100vw-32px))]", (demo || canAsk) && "h-[min(560px,calc(100dvh-48px))]")}
          >
            <div className="flex shrink-0 items-center gap-2 border-b border-line px-4 py-3">
              <span className="ai-orb relative grid size-7 place-items-center rounded-full"><Sparkles className="size-3.5 text-veyl" /></span>
              <div className="min-w-0 flex-1">
                <p className="text-[13.5px] font-semibold">Ask Veyl</p>
                <p className="truncate text-[11px] text-fg-3">{demo ? "Demo preview · synthetic incidents" : cfg?.configured ? `Answers from your incidents · ${cfg.model}` : cfg ? "Setup required" : configError ? "Connection unavailable" : "Checking connection…"}</p>
              </div>
              {turns.length > 0 && <button type="button" disabled={busy} onClick={() => setTurns([])} className="rounded-md px-2 py-1 text-[11.5px] text-fg-3 hover:bg-accent-soft hover:text-fg disabled:opacity-40">Clear</button>}
              <button ref={closeButton} type="button" onClick={() => setOpen(false)} aria-label="Close" className="grid size-7 place-items-center rounded-md text-fg-3 hover:bg-accent-soft hover:text-fg"><X className="size-4" /></button>
            </div>
            <div ref={transcript} className="min-h-0 flex-1 space-y-3 overflow-y-auto overscroll-contain px-4 py-3 [overflow-wrap:anywhere]" aria-live="polite">
              {demo && !c.ready ? <Thinking label="Loading demo incidents…" /> : !demo && configError ? (
                <div className="space-y-2 py-2">
                  <p className="text-[13px] text-fg-2" role="alert">Couldn’t load the assistant settings. {configError}</p>
                  <Button size="sm" onClick={loadAIConfig}>Retry</Button>
                </div>
              ) : !demo && !cfg ? <Thinking label="Checking the OpenRouter connection…" /> : !demo && !cfg?.configured ? (
                <div className="py-2">
                  <p className="text-[13px] text-fg-2">Connect your OpenRouter account to ask questions about your incidents.</p>
                  <Link href={c.base + "/settings#ai-assistant"} data-next-navigation onClick={() => setOpen(false)} className="mt-3 inline-flex items-center gap-1 text-[13px] font-medium text-fg underline underline-offset-2">Add an OpenRouter key <ArrowRight className="size-3.5" /></Link>
                </div>
              ) : turns.length === 0 ? (
                <div>
                  <p className="text-[13px] text-fg-2">{demo ? "Try an example question. Replies are computed from the synthetic incidents in this demo." : "Ask about attacks, tools, confidence or what to do next. Veyl answers from your incidents and links you straight to them."}</p>
                  <div className="mt-3 flex flex-col gap-1.5">
                    {(demo ? demoPrompts : starters).map((s, i) => (
                      <motion.button key={s} type="button" onClick={() => ask(s)} initial={{ opacity: 0, x: -6 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: 0.05 * i }} className="rounded-xl px-3 py-2 text-left text-[12.5px] text-fg-2 ring-1 ring-line-2 transition-colors hover:bg-accent-soft hover:text-fg">{s}</motion.button>
                    ))}
                  </div>
                </div>
              ) : (
                turns.map((t, i) => (
                  <motion.div key={i} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.2 }} className={cx(t.role === "user" ? "ml-8 rounded-2xl rounded-br-md bg-accent-soft px-3 py-2 text-[13px] text-fg" : "mr-2")}>
                    {t.role === "user" ? t.content : t.error ? <p className="text-[12.5px] text-ember">{t.content}</p> : <><AIText text={t.content} onNavigate={() => setOpen(false)} /><p className="mt-1 text-[10.5px] text-fg-3">{t.meta}</p></>}
                  </motion.div>
                ))
              )}
              {busy && <Thinking label="Looking through your incidents…" />}
            </div>
            {canAsk && (
              <form onSubmit={(e) => { e.preventDefault(); void ask(q); }} className="flex shrink-0 items-end gap-2 border-t border-line p-3">
                <label htmlFor="ask-veyl-q" className="sr-only">Your question</label>
                <textarea id="ask-veyl-q" ref={input} value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); void ask(q); } }} rows={1} maxLength={500} placeholder="What needs my attention?" className="max-h-28 min-h-9 min-w-0 flex-1 resize-none rounded-xl bg-transparent px-3 py-2 text-[13px] ring-1 ring-line-2 outline-none placeholder:text-fg-3 focus:ring-steel" />
                <Button type="submit" variant="primary" disabled={busy || !q.trim()} aria-label="Ask" className="h-9 w-9 px-0"><ArrowRight className="size-4" /></Button>
              </form>
            )}
          </motion.div>
        )}
      </AnimatePresence>
    </>
  );
}

const models = [
  ["qwen/qwen3.8-flash", "Qwen 3.8 Flash · recommended, about $0.0004 per answer"],
  ["qwen/qwen3.7-flash", "Qwen 3.7 Flash · cheapest Qwen"],
  ["deepseek/deepseek-v4.1-flash", "DeepSeek V4.1 Flash"],
  ["google/gemini-2.5-flash-lite", "Gemini 2.5 Flash Lite"],
];

/** What the answer cache saved: answers reused instead of paid for again. */
function CacheSavings({ s }: { s: CacheStats }) {
  const total = s.calls + s.hits;
  const pct = Math.round((s.hits / total) * 100);
  return (
    <div className="rounded-xl p-3 ring-1 ring-line-2">
      <div className="flex items-baseline justify-between gap-2">
        <p className="text-[12px] text-fg-3">Answer cache</p>
        <p className="text-[12px] text-fg-3"><b className="text-[15px] font-semibold text-fg tabular-nums">{pct}%</b> reused</p>
      </div>
      <div className="mt-2 flex h-1.5 overflow-hidden rounded-full bg-[var(--line)]" aria-hidden="true">
        <span className="bg-veyl" style={{ width: `${pct}%` }} />
      </div>
      <p className="mt-2 text-[12px] text-fg-2">
        {s.hits.toLocaleString("en-US")} answers reused, {s.calls.toLocaleString("en-US")} paid for
        {s.saved > 0 && <> · saved {usd(s.saved)}</>}
        {s.tokensOut > 0 && <> · {s.tokensOut.toLocaleString("en-US")} tokens not sent</>}
      </p>
      <p className="mt-1 text-[11.5px] text-fg-3">An incident is only explained again when its verdict changes, not when the attacker sends more of the same. Kept across restarts.</p>
    </div>
  );
}

/** Settings panel: the tenant's OpenRouter key and model. The key is write-only from here. */
export function AISettings() {
  const c = useConsole();
  const toast = useToast();
  const { config: cfg, error: configError } = useAIConfig(c.kind === "live");
  const [key, setKey] = useState("");
  const [model, setModel] = useState<string>();
  const [busy, setBusy] = useState(false);
  const chosen = model ?? cfg?.model ?? "qwen/qwen3.8-flash";
  const save = async () => {
    setBusy(true);
    try {
      setConfig(await api<AIConfig>("/api/v1/ai", { method: "PUT", body: JSON.stringify({ key, model: chosen }) }));
      setKey("");
      toast({ title: "AI assistant ready", body: "Open any incident or press Ask Veyl.", tone: "success" });
    } catch (e) {
      toast({ title: "Key not saved", body: e instanceof Error ? e.message : String(e), tone: "danger" });
    }
    setBusy(false);
  };
  const remove = async () => {
    setBusy(true);
    try {
      setConfig(await api<AIConfig>("/api/v1/ai", { method: "DELETE" }));
      toast({ title: "Key removed" });
    } catch (e) {
      toast({ title: "Couldn’t remove key", body: e instanceof Error ? e.message : String(e), tone: "danger" });
    } finally {
      setBusy(false);
    }
  };
  return (
    <section id="ai-assistant" className="scroll-mt-24">
    <Panel title="AI assistant" sub="Plain-language explanations and answers, using your own OpenRouter key.">
      {c.kind !== "live" ? <p className="text-[12.5px] text-fg-3">Not available in the demo.</p> : (
        <div className="space-y-3 text-[13px]">
          {configError ? <p className="text-fg-2" role="alert">Couldn’t load the assistant settings. <button type="button" className="underline underline-offset-2" onClick={loadAIConfig}>Retry</button></p> : (
            <p className="flex items-center gap-2 text-fg-2"><span className={cx("size-1.5 rounded-full", cfg?.configured ? "bg-veyl" : "bg-fg-3")} />{cfg?.configured ? "Connected. The key is stored encrypted and never shown again." : cfg ? "Not connected." : "Checking connection…"}</p>
          )}
          <div>
            <label htmlFor="ai-key" className="text-[12px] text-fg-3">{cfg?.configured ? "Replace key (optional)" : "OpenRouter API key"}</label>
            <input id="ai-key" type="password" autoComplete="off" spellCheck={false} value={key} onChange={(e) => setKey(e.target.value)} placeholder="sk-or-v1-…" className="mt-1 h-9 w-full rounded-xl bg-transparent px-3 font-mono text-[12.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
          </div>
          <div>
            <label htmlFor="ai-model" className="text-[12px] text-fg-3">Model</label>
            <input id="ai-model" list="ai-models" value={chosen} onChange={(e) => setModel(e.target.value.trim())} spellCheck={false} className="mt-1 h-9 w-full rounded-xl bg-transparent px-3 font-mono text-[12.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
            <datalist id="ai-models">{models.map(([id, label]) => <option key={id} value={id}>{label}</option>)}</datalist>
            <p className="mt-1 text-[11.5px] text-fg-3">Any OpenRouter model id works. Explanations are cached per incident, so reopening one costs nothing.</p>
          </div>
          <div className="flex flex-wrap items-center justify-end gap-2">
            {cfg?.configured && <Button variant="ghost" disabled={busy} onClick={remove}>Remove key</Button>}
            <Button variant="primary" disabled={busy || (!key && !cfg?.configured)} onClick={save}>{busy ? "Checking…" : cfg?.configured && !key ? "Save model" : "Save key"}</Button>
          </div>
          {cfg?.configured && cfg.cache && cfg.cache.calls + cfg.cache.hits > 0 && <CacheSavings s={cfg.cache} />}
          <p className="text-[11.5px] leading-relaxed text-fg-3">Sent to OpenRouter: incident evidence, request paths without query strings and user agents. Never sent: source IPs, request bodies, cookies or credentials. The AI can&apos;t block or unblock anything.</p>
        </div>
      )}
    </Panel>
    </section>
  );
}
