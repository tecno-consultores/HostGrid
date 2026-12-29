// SPDX-License-Identifier: GPL-3.0-only

import { useEffect, useRef, useState } from "react";
import { Check, Copy } from "lucide-react";

let lastCopyAnnouncement = "";

export function CopyActionButton({
  value,
  label,
}: {
  readonly value: string;
  readonly label: string;
}) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const [tipText, setTipText] = useState("");
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const handleCopy = async () => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    let ok = false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(value);
        ok = true;
      }
    } catch {
      ok = false;
    }

    let message = ok ? "Copiado" : "Error al copiar";
    if (message === lastCopyAnnouncement) {
      message += "\u00A0";
    }
    lastCopyAnnouncement = message;

    setState(ok ? "copied" : "failed");
    setTipText(message);
    timerRef.current = window.setTimeout(() => {
      setState("idle");
      setTipText("");
      timerRef.current = null;
    }, 2000);
  };

  return (
    <span className="inline-flex items-center gap-1.5">
      <button
        type="button"
        onClick={() => void handleCopy()}
        aria-label={label}
        data-copied={state === "copied" ? "" : undefined}
        data-failed={state === "failed" ? "" : undefined}
        className="hg-copy-btn inline-flex pointer-coarse:min-h-[44px] pointer-coarse:min-w-[44px] items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-800 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
      >
        {state === "copied" ? (
          <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
        ) : (
          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
        )}
        <span>Copiar</span>
      </button>
      <span
        role="status"
        className={`hg-copy-tip text-[11px] font-medium ${
          state === "failed" ? "text-red-300" : "text-emerald-300"
        }`}
      >
        {tipText}
      </span>
    </span>
  );
}
