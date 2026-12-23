import PageMeta from "@/components/layout/PageMeta";
import { Suspense, useEffect, useState, type CSSProperties } from "react";
import { useTheme } from "next-themes";
import { useTranslation } from "react-i18next";
import { BrowserRouter, Routes, Route, Outlet } from "react-router-dom";
import { Toaster } from "sonner";
import Sidebar from "@/components/layout/Sidebar";
import { CommandPalette } from "@/components/common/CommandPalette";
import routes from "./routes";
import { AuthProvider } from "@/shared/context/AuthContext";
import { ProtectedRoute } from "./ProtectedRoute";
import { AdminRoute } from "./AdminRoute";
import Login from "@/pages/Login";
import Register from "@/pages/Register";
import NotFound from "@/pages/NotFound";
import { getColorMode } from "@/shared/config/themes";
import { ThemeAtmosphere } from "@/components/theme/ThemeAtmosphere";
import { ThemeSfxListener } from "@/shared/audio/themeSfx";
import { installPanelHover } from "@/shared/utils/panelHover";

function ThemeToaster() {
  const { theme, forcedTheme } = useTheme();
  return (
    <Toaster
      theme={getColorMode(forcedTheme ?? theme)}
      position="bottom-right"
      richColors
      toastOptions={{
        className: "font-sans",
        style: {
          "--normal-bg": "hsl(var(--popover))",
          "--normal-text": "hsl(var(--popover-foreground))",
          "--normal-border": "hsl(var(--border))",
          "--border-radius": "var(--radius)",
        } as CSSProperties,
      }}
    />
  );
}

function AppLayout() {
  const { t: translate } = useTranslation();
  const [collapsed, setCollapsed] = useState(false);

  return (
    <div className="min-h-screen text-foreground">
      <Sidebar collapsed={collapsed} setCollapsed={setCollapsed} />
      <CommandPalette />
      <main
        className={`relative z-10 transition-all duration-200 min-h-screen ${
          collapsed ? "md:ml-16" : "md:ml-60"
        }`}
      >
        <Suspense
          fallback={
            <div role="status" className="p-6 text-muted-foreground">
              {translate("common:uiLoading")}
            </div>
          }
        >
          <Outlet />
        </Suspense>
      </main>
    </div>
  );
}

function App() {
  useEffect(() => installPanelHover(), []);

  return (
    <AuthProvider>
      <BrowserRouter>
        <ThemeAtmosphere />
        <ThemeSfxListener />
        <ThemeToaster />
        <div className="relative z-10 min-h-screen">
          <Routes>
            {/* Public Routes */}
            <Route path="/login" element={<><PageMeta titleKey="common:loginTitle" /><Login /></>} />
            <Route path="/register" element={<><PageMeta titleKey="common:registerTitle" /><Register /></>} />

            {/* Protected Routes */}
            <Route element={<ProtectedRoute />}>
              <Route element={<AppLayout />}>
                {routes.map((route) => (
                  <Route
                    key={route.path}
                    path={route.path}
                    element={route.adminOnly
                      ? <AdminRoute><PageMeta titleKey={route.titleKey} />{route.element}</AdminRoute>
                      : <><PageMeta titleKey={route.titleKey} />{route.element}</>}
                  />
                ))}
              </Route>
            </Route>

            {/* Catch all */}
            <Route path="*" element={<NotFound />} />
          </Routes>
        </div>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
