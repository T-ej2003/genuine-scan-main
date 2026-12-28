import { createElement, lazy, useState, type ComponentType } from "react";

// A resolved module can render without a second Suspense fallback after /me.
function routeModule<Props extends object>(load: () => Promise<{ default: ComponentType<Props> }>) {
  let resolved: ComponentType<Props> | undefined;
  let pending: ReturnType<typeof load> | undefined;
  const loadModule = () => pending ??= load().then((module) => {
    resolved = module.default;
    return module;
  }).catch((error) => {
    pending = undefined;
    throw error;
  });
  const fallback = lazy(loadModule);
  function Route(props: Props) {
    // Use the preload fast path on first render and keep the chosen type once mounted.
    const [Component] = useState(() => resolved ?? fallback);
    return createElement(Component, props);
  }
  return {
    prepare: () => void loadModule().catch(() => undefined),
    component: Route,
  };
}

export const overview = routeModule(() => import("@/pages/Dashboard"));
export const printerRuntime = routeModule(async () => ({
  default: (await import("@/features/printing/manufacturer-printer-runtime")).ManufacturerPrinterRuntimeProvider,
}));
