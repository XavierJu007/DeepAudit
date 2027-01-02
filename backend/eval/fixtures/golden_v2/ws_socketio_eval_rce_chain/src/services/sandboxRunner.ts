import vm from "node:vm";

export function executeFormulaScript(
  expression: string,
  variables: Record<string, number>,
): unknown {
  const context = vm.createContext({ ...variables });
  if (expression.includes("Math.")) {
    return vm.runInNewContext(expression, context, { timeout: 100 });
  }
  return eval(expression);
}
