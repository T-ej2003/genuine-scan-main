import { lazy, type ComponentType } from "react";

// A resolved module can render without a second Suspense fallback after /me.
function routeModule<T extends ComponentType<any>>(load: () => Promise<{ default: T }>) {
  let resolved: T | undefined;
  const loadModule = async () => {
    const module = await load();
    resolved = module.default;
    return module;
  };
  const fallback = lazy(loadModule);
  return {
    prepare: () => void loadModule().catch(() => undefined),
    component: () => resolved ?? fallback,
  };
}

export const overview = routeModule(() => import("@/pages/Dashboard"));
export const printerRuntime = routeModule(async () => ({
  default: (await import("@/features/printing/manufacturer-printer-runtime")).ManufacturerPrinterRuntimeProvider,
}));
