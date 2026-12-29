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
      "src/__tests__/main.test.tsx",
      "src/utils/__tests__/*.unit.ts",
      "src/api/__tests__/client.unit.ts",
      "src/context/__tests__/AuthContext.unit.tsx",
      "src/components/__tests__/PaginationBar.unit.tsx",
      "src/components/__tests__/ErrorBoundary.unit.tsx",
      "src/components/__tests__/CopyActionButton.unit.tsx",
      "src/components/__tests__/Badges.unit.tsx",
      "src/pages/operations/__tests__/VaultSection.unit.tsx",
      "src/pages/host-detail/__tests__/RevokeCredentialDialog.unit.tsx",
    ],
    css: false,
  },
});
