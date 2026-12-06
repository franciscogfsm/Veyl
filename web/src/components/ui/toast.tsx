"use client";

import { AnimatePresence, motion } from "motion/react";
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

type Tone = "neutral" | "success" | "warning" | "danger";
type Toast = { id: number; title: string; body?: string; tone: Tone };

const Ctx = createContext<(t: Omit<Toast, "id" | "tone"> & { tone?: Tone }) => void>(() => {});

export const useToast = () => useContext(Ctx);

const dot: Record<Tone, string> = {
  neutral: "bg-steel",
  success: "bg-ice",
  warning: "bg-silver",
  danger: "bg-ember",
};

export function Toaster({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const push = useCallback((t: Omit<Toast, "id" | "tone"> & { tone?: Tone }) => {
    const id = Date.now() + Math.random();
    setToasts((xs) => [...xs.slice(-3), { id, tone: "neutral", ...t }]);
    setTimeout(() => setToasts((xs) => xs.filter((x) => x.id !== id)), 5200);
  }, []);
  const value = useMemo(() => push, [push]);
  return (
    <Ctx.Provider value={value}>
      {children}
      <div className="pointer-events-none fixed right-4 bottom-4 z-[100] flex w-[min(380px,calc(100vw-2rem))] flex-col gap-2" role="region" aria-live="polite" aria-label="Notifications">
        <AnimatePresence initial={false}>
          {toasts.map((t) => (
            <motion.div
              key={t.id}
              layout
              initial={{ opacity: 0, y: 16, scale: 0.96, filter: "blur(6px)" }}
              animate={{ opacity: 1, y: 0, scale: 1, filter: "blur(0px)" }}
              exit={{ opacity: 0, x: 24, scale: 0.98, transition: { duration: 0.18 } }}
              transition={{ type: "spring", stiffness: 420, damping: 34 }}
              className="glass glass-strong pointer-events-auto px-4 py-3"
            >
              <div className="flex items-start gap-3">
                <span className={`mt-1.5 size-1.5 shrink-0 rounded-full ${dot[t.tone]}`} />
                <div className="min-w-0">
                  <p className="text-[13px] font-medium text-fg">{t.title}</p>
                  {t.body && <p className="mt-0.5 text-[12.5px] leading-relaxed text-fg-2">{t.body}</p>}
                </div>
              </div>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </Ctx.Provider>
  );
}
