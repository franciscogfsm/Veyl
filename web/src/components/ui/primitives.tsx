"use client";

import { animate, motion, useMotionValue, useReducedMotion, useTransform } from "motion/react";
import Link from "next/link";
import { forwardRef, useEffect, type ButtonHTMLAttributes, type ComponentProps, type ReactNode } from "react";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

/* ---------- Surface ---------- */

export function Glass({ className, strong, children, ...rest }: ComponentProps<"div"> & { strong?: boolean }) {
  return (
    <div className={cx("glass", strong && "glass-strong", className)} {...rest}>
      {children}
    </div>
  );
}

export function Panel({ title, action, children, className, sub }: { title?: ReactNode; sub?: ReactNode; action?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <Glass data-panel="" className={cx("flex min-w-0 flex-col", className)}>
      {(title || action) && (
        <div data-panel-header="" className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 px-4 pt-4 pb-3 sm:px-5">
          <div className="min-w-0">
            {title && <h2 className="text-[13px] font-medium tracking-[-0.01em] text-fg">{title}</h2>}
            {sub && <p className="mt-0.5 text-[12px] text-fg-3">{sub}</p>}
          </div>
          {action}
        </div>
      )}
      <div data-panel-body="" className="min-w-0 flex-1 px-4 pb-4 sm:px-5 sm:pb-5">{children}</div>
    </Glass>
  );
}

/* ---------- Buttons ---------- */

type BtnVariant = "primary" | "secondary" | "ghost" | "danger" | "accent";
const btn: Record<BtnVariant, string> = {
  primary:
    "bg-fg text-bg hover:opacity-90 shadow-[0_1px_0_rgb(255_255_255/0.25)_inset,0_6px_20px_-8px_rgb(97_147_170/0.6)]",
  secondary: "glass glass-strong text-fg hover:bg-[var(--glass-2)]",
  ghost: "text-fg-2 hover:text-fg hover:bg-accent-soft",
  danger: "bg-ember/15 text-ember ring-1 ring-ember/30 hover:bg-ember/20",
  accent: "bg-accent-soft text-accent ring-1 ring-steel/35 hover:bg-steel/20",
};

export const Button = forwardRef<HTMLButtonElement, ButtonHTMLAttributes<HTMLButtonElement> & { variant?: BtnVariant; size?: "sm" | "md" | "lg" }>(
  function Button({ variant = "secondary", size = "md", className, children, ...rest }, ref) {
    return (
      <button
        ref={ref}
        className={cx(
          "inline-flex items-center justify-center gap-2 rounded-[10px] font-medium whitespace-nowrap transition-[opacity,background,transform] duration-200 active:scale-[0.98] disabled:pointer-events-none disabled:opacity-40",
          size === "sm" && "h-7 px-2.5 text-[12px]",
          size === "md" && "h-8.5 px-3.5 text-[13px]",
          size === "lg" && "h-11 px-5 text-[14px]",
          btn[variant],
          className,
        )}
        {...rest}
      >
        {children}
      </button>
    );
  },
);

export function ButtonLink({ href, variant = "secondary", size = "md", className, children, ...rest }: ComponentProps<typeof Link> & { variant?: BtnVariant; size?: "sm" | "md" | "lg" }) {
  return (
    <Link
      href={href}
      className={cx(
        "inline-flex items-center justify-center gap-2 rounded-[10px] font-medium whitespace-nowrap transition-[opacity,background,transform] duration-200 active:scale-[0.98]",
        size === "sm" && "h-7 px-2.5 text-[12px]",
        size === "md" && "h-8.5 px-3.5 text-[13px]",
        size === "lg" && "h-11 px-5 text-[14px]",
        btn[variant],
        className,
      )}
      {...rest}
    >
      {children}
    </Link>
  );
}

/* ---------- Badges ---------- */

export type Tone = "neutral" | "veyl" | "vercel" | "high" | "muted" | "outline";
const badge: Record<Tone, string> = {
  neutral: "bg-accent-soft text-fg-2",
  veyl: "bg-[color-mix(in_oklab,var(--data-veyl)_16%,transparent)] text-veyl",
  vercel: "bg-[color-mix(in_oklab,var(--data-vercel)_18%,transparent)] text-vercel",
  high: "bg-ember/14 text-ember",
  muted: "text-fg-3 bg-line",
  outline: "ring-1 ring-line-2 text-fg-2",
};

export function Badge({ tone = "neutral", children, className, dot }: { tone?: Tone; children: ReactNode; className?: string; dot?: boolean }) {
  return (
    <span className={cx("inline-flex h-5 items-center gap-1.5 rounded-full px-2 text-[11px] font-medium whitespace-nowrap", badge[tone], className)}>
      {dot && <span className="size-1.5 rounded-full bg-current" />}
      {children}
    </span>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="inline-flex h-5 min-w-5 items-center justify-center rounded-[5px] px-1 font-mono text-[10.5px] text-fg-3 ring-1 ring-line-2">{children}</kbd>;
}

/* ---------- Numbers ---------- */

/** Spring-animated number. Falls back to the final value with reduced motion. */
export function Num({ value, format = (n) => Math.round(n).toLocaleString("en-US"), className }: { value: number; format?: (n: number) => string; className?: string }) {
  const reduce = useReducedMotion();
  const mv = useMotionValue(reduce ? value : 0);
  const text = useTransform(mv, format);
  useEffect(() => {
    if (reduce) {
      mv.set(value);
      return;
    }
    const c = animate(mv, value, { type: "spring", stiffness: 70, damping: 20, restDelta: 0.5 });
    return c.stop;
  }, [value, mv, reduce]);
  return <motion.span className={cx("tabular", className)}>{text}</motion.span>;
}

export function Stat({ label, value, hint, tone, format }: { label: string; value: number; hint?: ReactNode; tone?: "veyl" | "vercel" | "high"; format?: (n: number) => string }) {
  return (
    <div data-stat="" className="min-w-0">
      <p className="text-[12px] text-fg-3">{label}</p>
      <p data-stat-value="" className={cx("mt-1 text-[22px] font-semibold sm:text-[26px] tracking-[-0.03em]", tone === "veyl" && "text-veyl", tone === "vercel" && "text-vercel", tone === "high" && "text-ember", !tone && "text-fg")}>
        <Num value={value} format={format} />
      </p>
      {hint && <p data-stat-hint="" className="mt-1 text-[11.5px] leading-snug text-fg-3 sm:text-[12px]">{hint}</p>}
    </div>
  );
}

/* ---------- States ---------- */

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("skeleton", className)} aria-hidden />;
}

export function Empty({ icon, title, body, action }: { icon?: ReactNode; title: string; body?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
      <div className="relative mb-4 grid size-12 place-items-center rounded-2xl text-fg-3 ring-1 ring-line-2">
        <div className="absolute inset-0 rounded-2xl bg-[radial-gradient(circle_at_50%_0%,var(--accent-soft),transparent_70%)]" />
        {icon}
      </div>
      <p className="text-[14px] font-medium text-fg">{title}</p>
      {body && <p className="mt-1.5 max-w-sm text-[13px] leading-relaxed text-fg-3">{body}</p>}
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

/* ---------- Segmented control ---------- */

export function Segmented<T extends string>({ value, onChange, options, layoutId }: { value: T; onChange: (v: T) => void; options: { value: T; label: ReactNode }[]; layoutId: string }) {
  return (
    <div role="tablist" className="inline-flex rounded-[10px] bg-line p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          role="tab"
          aria-selected={o.value === value}
          onClick={() => onChange(o.value)}
          className={cx("relative h-7 rounded-[8px] px-3 text-[12px] font-medium transition-colors", o.value === value ? "text-fg" : "text-fg-3 hover:text-fg-2")}
        >
          {o.value === value && (
            <motion.span layoutId={layoutId} className="absolute inset-0 rounded-[8px] bg-[var(--glass-2)] shadow-[var(--glass-shadow)]" transition={{ type: "spring", stiffness: 500, damping: 38 }} />
          )}
          <span className="relative">{o.label}</span>
        </button>
      ))}
    </div>
  );
}

export function Switch({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cx("relative h-5 w-9 rounded-full transition-colors disabled:opacity-40", checked ? "bg-steel" : "bg-line-2")}
    >
      <motion.span layout transition={{ type: "spring", stiffness: 600, damping: 35 }} className={cx("absolute top-0.5 size-4 rounded-full bg-white shadow", checked ? "right-0.5" : "left-0.5")} />
    </button>
  );
}
