import express, { type Express, type Request, type Response } from "express";
import { createExpressMiddleware } from "@trpc/server/adapters/express";
import { appRouter } from "./router";

export function handleHealthCheck(_req: Request, res: Response): void {
  res.status(200).json({ ok: true });
}

export function createTrpcServer(): Express {
  const app = express();
  app.use(express.json());
  app.get("/api/health", handleHealthCheck);
  app.use("/api/trpc", createExpressMiddleware({ router: appRouter }));
  return app;
}
