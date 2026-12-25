const express = require("express");
const lodash = require("lodash");
const serialize = require("node-serialize");
const { requireAdmin } = require("../middleware/auth");

const router = express.Router();
const comments = [];

router.post("/api/admin/roles", (req, res) => {
  res.json({ updated: req.body });
});

router.delete("/api/admin/users/:id", requireAdmin, (req, res) => {
  res.json({ deleted: req.params.id });
});

router.get("/api/comments", (req, res) => {
  res.json({ items: comments });
});

router.post("/api/comments", (req, res) => {
  comments.push(req.body.html);
  res.status(201).json({ ok: true });
});

router.post("/api/profile/merge", (req, res) => {
  const merged = lodash.merge({}, req.body);
  res.json(merged);
});

router.post("/api/session/restore", (req, res) => {
  const restored = serialize.unserialize(req.body.data);
  res.json({ restored });
});

module.exports = router;
