export function mergeRuntimeOptions(
  target: Record<string, unknown>,
  src: Record<string, unknown>,
): Record<string, unknown> {
  for (const key of Object.keys(src)) {
    const val = src[key];
    if (val && typeof val === "object" && !Array.isArray(val)) {
      const existing = target[key];
      const nextTarget =
        existing && typeof existing === "object"
          ? (existing as Record<string, unknown>)
          : {};
      target[key] = mergeRuntimeOptions(nextTarget, val as Record<string, unknown>);
    } else {
      target[key] = src[key];
    }
  }
  return target;
}
