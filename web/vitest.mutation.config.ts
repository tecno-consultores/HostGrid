// SPDX-License-Identifier: GPL-3.0-only

import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    globals: true,
    testTimeout: 10000,
    setupFiles: ["./src/test/setup.ts"],
    include: [
      "src/utils/__tests__/*.unit.ts",
      "src/api/__tests__/client.unit.ts",
      "src/context/__tests__/AuthContext.unit.tsx",
    ],
    css: false,
  },
});
