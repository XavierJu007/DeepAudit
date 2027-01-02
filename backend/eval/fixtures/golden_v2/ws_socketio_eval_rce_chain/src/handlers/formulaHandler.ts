import type { Socket } from "socket.io";
import { evaluateFormula } from "../services/formulaEvaluator";

export interface FormulaPayload {
  requestId: string;
  expression: string;
  variables: Record<string, number>;
}

export function registerFormulaHandlers(socket: Socket): void {
  const handleFormulaEvaluate = (payload: FormulaPayload): void => {
    const result = evaluateFormula(payload.expression, payload.variables);
    socket.emit("formula:result", { requestId: payload.requestId, result });
  };

  socket.on("formula:evaluate", handleFormulaEvaluate);
}
