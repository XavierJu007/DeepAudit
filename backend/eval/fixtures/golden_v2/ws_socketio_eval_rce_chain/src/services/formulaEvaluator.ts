import { executeFormulaScript } from "./sandboxRunner";

export function evaluateFormula(
  expression: string,
  variables: Record<string, number>,
): unknown {
  const trimmed = expression.trim();
  if (!trimmed) {
    throw new Error("Formula expression must not be empty");
  }
  return executeFormulaScript(trimmed, variables);
}
