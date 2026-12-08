"use client";

import { useEffect, useState } from "react";
import { Button, Panel, cx } from "@/components/ui/primitives";
import { useToast } from "@/components/ui/toast";
import { api, useConsole } from "@/lib/console";

type AlertConfig = { available: boolean; emails: string[]; maxPerHour: number };

/** Settings panel: who gets an email when Veyl catches or blocks an attacker. */
export function AlertSettings() {
  const c = useConsole();
  const toast = useToast();
  const live = c.kind === "live";
  const [cfg, setCfg] = useState<AlertConfig>();
  const [error, setError] = useState(false);
  const [text, setText] = useState<string>();
  const [busy, setBusy] = useState<"" | "save" | "test" | "off">("");

  useEffect(() => {
    if (!live) return;
    let on = true;
    api<AlertConfig>("/api/v1/alerts").then((x) => on && setCfg(x), () => on && setError(true));
    return () => { on = false; };
  }, [live]);

  const value = text ?? cfg?.emails.join(", ") ?? "";
  const emails = value.split(/[\s,;]+/).map((e) => e.trim()).filter(Boolean);
  const dirty = cfg !== undefined && emails.join(",") !== cfg.emails.join(",");

  const run = async (kind: "save" | "test" | "off") => {
    setBusy(kind);
    try {
      if (kind === "test") {
        const r = await api<{ sent: number }>("/api/v1/alerts/test", { method: "POST" });
        toast({ title: "Test email sent", body: `Check ${r.sent === 1 ? "the inbox" : `all ${r.sent} inboxes`} (and spam).`, tone: "success" });
      } else {
        const next = await api<AlertConfig>("/api/v1/alerts", kind === "off" ? { method: "DELETE" } : { method: "PUT", body: JSON.stringify({ emails }) });
        setCfg(next);
        setText(undefined);
        toast({ title: kind === "off" ? "Email alerts off" : next.emails.length ? "Email alerts on" : "Email alerts off", tone: "success" });
      }
    } catch (e) {
      toast({ title: kind === "test" ? "Test email failed" : "Not saved", body: e instanceof Error ? e.message : String(e), tone: "danger" });
    }
    setBusy("");
  };

  const on = !!cfg?.emails.length;
  return (
    <section id="alerts" className="scroll-mt-24">
      <Panel title="Email alerts" sub="An email when an attacker reaches high confidence, and when Veyl blocks one.">
        {!live ? <p className="text-[12.5px] text-fg-3">Not available in the demo.</p> : error ? (
          <p className="text-[13px] text-fg-2" role="alert">Couldn&apos;t load alert settings.</p>
        ) : !cfg ? <p className="text-[13px] text-fg-3">Loading…</p> : (
          <div className="space-y-3 text-[13px]">
            <p className="flex items-center gap-2 text-fg-2">
              <span className={cx("size-1.5 rounded-full", on && cfg.available ? "bg-veyl" : "bg-fg-3")} />
              {!cfg.available ? "Email isn’t set up on this server yet." : on ? `On · ${cfg.emails.length} recipient${cfg.emails.length === 1 ? "" : "s"}` : "Off"}
            </p>
            {!cfg.available && (
              <p className="rounded-xl bg-accent-soft px-3 py-2 text-[12px] leading-relaxed text-fg-2">
                Set <span className="font-mono">VEYL_SMTP_HOST</span>, <span className="font-mono">VEYL_SMTP_USER</span>, <span className="font-mono">VEYL_SMTP_PASS</span> and <span className="font-mono">VEYL_ALERT_FROM</span> on the engine and restart it. Any provider works: Resend, Postmark, SES or Gmail. You can save addresses now.
              </p>
            )}
            <div>
              <label htmlFor="alert-emails" className="text-[12px] text-fg-3">Send to (up to 5, comma separated)</label>
              <input id="alert-emails" type="text" inputMode="email" autoComplete="email" spellCheck={false} value={value} onChange={(e) => setText(e.target.value)} placeholder="you@company.com, security@company.com" className="mt-1 h-9 w-full rounded-xl bg-transparent px-3 font-mono text-[12.5px] ring-1 ring-line-2 outline-none focus:ring-steel" />
            </div>
            <div className="flex flex-wrap items-center justify-end gap-2">
              {on && <Button variant="ghost" disabled={!!busy} onClick={() => run("off")}>Turn off</Button>}
              {on && cfg.available && !dirty && <Button disabled={!!busy} onClick={() => run("test")}>{busy === "test" ? "Sending…" : "Send test email"}</Button>}
              <Button variant="primary" disabled={!!busy || !dirty || emails.length > 5} onClick={() => run("save")}>{busy === "save" ? "Saving…" : "Save"}</Button>
            </div>
            <p className="text-[11.5px] leading-relaxed text-fg-3">One email per minute at most, grouping everything caught in that minute, and no more than {cfg.maxPerHour} an hour. Each one shows the attacker&apos;s IP, network, country, what it did and a link to the evidence. Addresses are stored encrypted.</p>
          </div>
        )}
      </Panel>
    </section>
  );
}
