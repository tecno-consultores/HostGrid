// SPDX-License-Identifier: GPL-3.0-only

import { Component, type ErrorInfo, type ReactNode } from "react";
import { ShieldAlert } from "lucide-react";

interface ErrorBoundaryProps {
  readonly children: ReactNode;
}

interface ErrorBoundaryState {
  readonly hasError: boolean;
  readonly message: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  override state: ErrorBoundaryState = {
    hasError: false,
    message: "",
  };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error?.message || "Error inesperado en la interfaz.",
    };
  }

  override componentDidCatch(_error: Error, _info: ErrorInfo): void {
    // Intentionally keep console silent in production; state renders accessible fallback UI.
  }

  private handleReload = (): void => {
    window.location.reload();
  };

  override render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <div className="flex min-h-screen items-center justify-center bg-[#090e1a] px-4 text-slate-100">
        <div
          role="alert"
          className="w-full max-w-md space-y-4 rounded-lg border border-red-800 bg-[#0f172a] p-6 shadow-xl"
        >
          <div className="flex items-center gap-2 text-red-300">
            <ShieldAlert className="h-5 w-5 shrink-0" aria-hidden="true" />
            <h1 className="text-base font-semibold">Error inesperado en la consola HostGrid</h1>
          </div>
          <p className="text-xs text-slate-300">
            Se detectó una excepción al renderizar la vista actual. Puedes recargar la aplicación de
            forma segura sin perder tus cambios guardados en el Control Plane.
          </p>
          <p className="rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-red-200">
            {this.state.message}
          </p>
          <button
            type="button"
            onClick={this.handleReload}
            className="w-full rounded-md bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300"
          >
            Recargar consola
          </button>
        </div>
      </div>
    );
  }
}
