import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globals: true,
    environment: "node",
    include: ["test/sdk/**/*.test.ts"],
    exclude: [
      "test/sdk/xochi-sdk.test.ts",
      "test/sdk/settlement-splitting.test.ts",
      "test/sdk/sdk-public-input-counts.test.ts",
      "test/sdk/credential-request.test.ts",
    ],
    testTimeout: 180_000,
    hookTimeout: 120_000,
    sequence: { concurrent: false },
    fileParallelism: false,
  },
});
