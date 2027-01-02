import { createServer } from "node:http";
import express from "express";
import { Server } from "socket.io";
import { registerFormulaHandlers } from "./handlers/formulaHandler";

export function startRealtimeServer(port: number): Server {
  const app = express();
  app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
  });

  const httpServer = createServer(app);
  const io = new Server(httpServer);

  io.on("connection", (socket) => {
    registerFormulaHandlers(socket);
  });

  httpServer.listen(port);
  return io;
}
