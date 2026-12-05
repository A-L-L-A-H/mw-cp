import react from "@vitejs/plugin-react";
import { createSkinInitScript } from "@moonwitness/ui/themes";
import { defineConfig, type Plugin } from "vite";

function themeInitScript(): Plugin {
  return {
    name: "moonwitness-theme-init-script",
    transformIndexHtml(html) {
      const script = createSkinInitScript();
      return html.replace("<!-- MW_THEME_INIT_SCRIPT -->", `<script>${script}</script>`);
    },
  };
}

export default defineConfig({
  plugins: [react(), themeInitScript()],
  base: "/",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2020",
    assetsInlineLimit: 0,
  },
});