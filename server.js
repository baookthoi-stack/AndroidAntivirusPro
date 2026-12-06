import express from "express";
import multer from "multer";
import cors from "cors";
import rateLimit from "express-rate-limit";
import "dotenv/config";

const app = express();
const port = Number(process.env.PORT || 3000);
const apiKey = process.env.VT_API_KEY;

if (!apiKey) {
  console.error("Missing VT_API_KEY. Copy .env.example to .env and set the key.");
  process.exit(1);
}

app.use(cors({ origin: process.env.CORS_ORIGIN || "*" }));
app.use(express.json({ limit: "32kb" }));
app.use("/api", rateLimit({ windowMs: 60_000, limit: 20, standardHeaders: true, legacyHeaders: false }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 32 * 1024 * 1024, files: 1 }
});

app.get("/health", (_req, res) => res.json({ ok: true }));

app.post("/api/scan", upload.single("file"), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: "Missing file field." });
    const form = new FormData();
    const blob = new Blob([req.file.buffer], { type: req.file.mimetype || "application/octet-stream" });
    form.append("file", blob, req.file.originalname || "upload.bin");

    const vt = await fetch("https://www.virustotal.com/api/v3/files", {
      method: "POST",
      headers: { "x-apikey": apiKey },
      body: form
    });
    const body = await vt.json().catch(() => ({}));
    if (!vt.ok) {
      return res.status(vt.status).json({
        error: body?.error?.message || `VirusTotal returned HTTP ${vt.status}`
      });
    }
    return res.json({ analysisId: body?.data?.id });
  } catch (err) {
    console.error("Scan request failed:", err?.message || err);
    return res.status(500).json({ error: "Could not submit file for analysis." });
  }
});

app.get("/api/analysis/:id", async (req, res) => {
  try {
    const id = encodeURIComponent(req.params.id);
    const vt = await fetch(`https://www.virustotal.com/api/v3/analyses/${id}`, {
      headers: { "x-apikey": apiKey }
    });
    const body = await vt.json().catch(() => ({}));
    if (!vt.ok) {
      return res.status(vt.status).json({
        error: body?.error?.message || `VirusTotal returned HTTP ${vt.status}`
      });
    }
    const a = body?.data?.attributes || {};
    return res.json({
      status: a.status || "queued",
      stats: a.stats || {},
      date: a.date || null
    });
  } catch (err) {
    console.error("Analysis lookup failed:", err?.message || err);
    return res.status(500).json({ error: "Could not retrieve analysis." });
  }
});

app.listen(port, "0.0.0.0", () => {
  console.log(`Antivirus proxy listening on http://0.0.0.0:${port}`);
});
