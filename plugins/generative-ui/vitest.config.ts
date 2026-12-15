import { defineConfig } from "vitest/config";
import { sharedWorkerProjects } from "../../vitest.shared.js";
export default defineConfig({
  test: {
    projects: sharedWorkerProjects({
      pkgDir: import.meta.dirname,
      name: "bb-plugin-bb--generative-ui",
      include: ["*.test.{ts,tsx}"],
    }),
  },
});
