import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import svgr from "vite-plugin-svgr";
import path from "path";

// https://vite.dev/config/
export default defineConfig({
  plugins: [
    react(),
    svgr({
      svgrOptions: {
        icon: true,
        exportType: "named",
        namedExport: "ReactComponent",
      },
    }),
  ],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          const marker = "node_modules/";
          const lastIdx = id.lastIndexOf(marker);
          if (lastIdx === -1) return undefined;
          const pkgPath = id.slice(lastIdx + marker.length);
          const pkgName = pkgPath.startsWith("@")
            ? pkgPath.split("/").slice(0, 2).join("/")
            : pkgPath.split("/")[0];

          if (
            pkgName === "react" ||
            pkgName === "react-dom" ||
            pkgName === "react-router" ||
            pkgName === "react-router-dom" ||
            pkgName === "scheduler"
          ) {
            return "vendor-react";
          }
          if (
            pkgName === "recharts" ||
            pkgName.startsWith("d3-") ||
            pkgName === "victory-vendor"
          ) {
            return "vendor-charts";
          }
          if (pkgName.startsWith("@radix-ui/")) {
            return "vendor-radix";
          }
          if (pkgName === "lucide-react") {
            return "vendor-icons";
          }
          if (pkgName === "i18next" || pkgName === "react-i18next") {
            return "vendor-i18n";
          }
          if (
            pkgName === "clsx" ||
            pkgName === "tailwind-merge" ||
            pkgName === "sonner"
          ) {
            return "utils";
          }
          return undefined;
        },
      },
    },
    chunkSizeWarningLimit: 1000,
    sourcemap: false,
    minify: 'terser',
    terserOptions: {
      compress: {
        drop_console: true,
        drop_debugger: true,
      },
    },
  },
  server: {
    port: 5173,
    host: true,
    open: true,
    cors: {
      origin: true,
      credentials: true,
      methods: ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
      allowedHeaders: [
        "Authorization",
        "Content-Type",
        "X-DashScope-SSE",
        "X-Requested-With",
      ],
    },
    proxy: {
      "/api": {
        target: process.env.VITE_API_TARGET || "http://127.0.0.1:8000",
        changeOrigin: true,
        secure: false,
      },
      "/dashscope-proxy": {
        target: "https://dashscope.aliyuncs.com",
        changeOrigin: true,
        secure: true,
        rewrite: (path) => path.replace(/^\/dashscope-proxy/, ""),
        configure: (proxy) => {
          proxy.on("proxyReq", (proxyReq) => {
            proxyReq.setHeader("origin", "https://dashscope.aliyuncs.com");
          });
        },
      },
    },
  },
  preview: {
    port: 5173,
    host: true,
  },
  optimizeDeps: {
    include: [
      'react',
      'react-dom',
      'react-router-dom',
      'sonner'
    ],
  },
});
