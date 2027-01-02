import express, { type Express } from "express";
import { router as previewRouter } from "./routes/preview_route";

export function createPreviewApp(): Express {
  const app = express();
  app.use(express.json());
  app.use("/api/previews", previewRouter);
  return app;
}
