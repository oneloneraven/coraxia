import { defineConfig } from "vite";

export default defineConfig({
  build: {
    outDir: "dist",
    emptyOutDir: true,
    rollupOptions: {
      input: { index: "index.html", "ui/core": "src/ui/styles.css" },
      output: {
        assetFileNames: asset =>
          asset.names?.some(name => name.endsWith(".css")) ? "ui/core.css" : "ui/fonts/[name][extname]",
      },
    },
  },
});
