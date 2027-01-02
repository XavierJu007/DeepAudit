import express from "express";
import { renderBannerDocument } from "./bannerRenderer";
import { redisClient } from "./redisClient";

const app = express();

app.get("/banners/featured", async (_req, res) => {
  const bannerHtml = (await redisClient.get("banner:featured_html")) ?? "";
  const container = { innerHTML: "" };
  container.innerHTML = bannerHtml;
  res.status(200).type("html").send(renderBannerDocument(container.innerHTML));
});

export default app;
