import { Router, type Request, type Response } from "express";
import { schedulePreviewFetch } from "../services/preview_pipeline";

export const router = Router();

export function handlePreviewRequest(req: Request, res: Response): void {
  const rawUrl = String(req.body?.targetUrl ?? "");
  schedulePreviewFetch(rawUrl)
    .then((result) => {
      res.status(200).json(result);
    })
    .catch(() => {
      res.status(502).json({ error: "Preview retrieval failed" });
    });
}

router.post("/fetch", handlePreviewRequest);
