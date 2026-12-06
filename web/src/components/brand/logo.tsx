"use client";

import { motion, useReducedMotion } from "motion/react";

/** The Veyl mark. Geometry is fixed by the brand spec; only fills vary by variant. */
const OUTER = "M5 9 L24 40 L43 9 H33 L24 25 L15 9 Z";
const INNER = "M15 9 L24 25 L33 9 L24 15 Z";

type Variant = "color" | "mono" | "ink";

const fills: Record<Variant, [string, string]> = {
  color: ["var(--mark-outer, #c6e8f4)", "#6193aa"], // midnight on light surfaces, ice on dark
  mono: ["currentColor", "currentColor"],
  ink: ["#0b1017", "#6193aa"],
};

export function Mark({ size = 24, variant = "color", className }: { size?: number; variant?: Variant; className?: string }) {
  const [o, i] = fills[variant];
  return (
    <svg viewBox="0 0 48 48" width={size} height={size} className={className} aria-hidden>
      <path d={OUTER} fill={o} />
      <path d={INNER} fill={i} opacity={variant === "mono" ? 0.55 : 1} />
    </svg>
  );
}

/** Logo reveal: the inner facet drops into place, then the outer chevron resolves around it. */
export function AnimatedMark({ size = 64, delay = 0 }: { size?: number; delay?: number }) {
  const reduce = useReducedMotion();
  return (
    <svg viewBox="0 0 48 48" width={size} height={size} aria-hidden style={{ overflow: "visible" }}>
      <defs>
        <linearGradient id="veyl-sheen" x1="0" x2="1" y1="0" y2="1">
          <stop offset="0" stopColor="#ffffff" stopOpacity="0" />
          <stop offset="0.5" stopColor="#ffffff" stopOpacity="0.55" />
          <stop offset="1" stopColor="#ffffff" stopOpacity="0" />
        </linearGradient>
        <clipPath id="veyl-clip">
          <path d={OUTER} />
        </clipPath>
      </defs>
      <motion.path
        d={OUTER}
        fill="var(--mark-outer, #c6e8f4)"
        initial={reduce ? false : { opacity: 0, scale: 0.86, y: -2 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        transition={{ delay: delay + 0.25, type: "spring", stiffness: 180, damping: 18 }}
        style={{ originX: "50%", originY: "40%" }}
      />
      <motion.path
        d={INNER}
        fill="#6193aa"
        initial={reduce ? false : { opacity: 0, y: -10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay, type: "spring", stiffness: 260, damping: 20 }}
      />
      {!reduce && (
        <g clipPath="url(#veyl-clip)">
          <motion.rect
            x={-30}
            y={0}
            width={24}
            height={48}
            fill="url(#veyl-sheen)"
            initial={{ x: -30 }}
            animate={{ x: 60 }}
            transition={{ delay: delay + 0.75, duration: 1.1, ease: [0.22, 1, 0.36, 1] }}
          />
        </g>
      )}
    </svg>
  );
}

export function Wordmark({ className = "" }: { className?: string }) {
  return (
    <span className={`inline-flex items-center gap-2 ${className}`}>
      <Mark size={22} />
      <span className="text-[17px] font-semibold tracking-[-0.03em] text-fg">veyl</span>
    </span>
  );
}
