import fs from "fs";
import path from "path";
import multer from "multer";
import type { RequestHandler } from "express";
import { randomUUID } from "crypto";

const uploadsRoot = path.resolve(
  process.env.SUPPORT_ISSUE_UPLOAD_DIR ||
    process.env.UPLOADS_DIR ||
    path.join(process.env.TMPDIR || "/tmp", "mscqr-support-issues")
);

const ensureDir = () => {
  if (!fs.existsSync(uploadsRoot)) {
    fs.mkdirSync(uploadsRoot, { recursive: true });
  }
};

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    ensureDir();
    cb(null, uploadsRoot);
  },
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || "").toLowerCase();
    cb(null, `${Date.now()}-${randomUUID()}${ext || ".png"}`);
  },
});

const allowedMimeTypes = new Set(["image/png", "image/jpeg", "image/jpg", "image/webp"]);

const fileFilter: multer.Options["fileFilter"] = (_req, file, cb) => {
  const mime = String(file.mimetype || "").toLowerCase();
  if (!allowedMimeTypes.has(mime)) return cb(new Error("Unsupported screenshot format"));
  cb(null, true);
};

const supportIssueUpload = multer({
  storage,
  limits: {
    fileSize: Number(process.env.SUPPORT_REPORT_SCREENSHOT_MAX_BYTES || String(6 * 1024 * 1024)),
    files: 1,
  },
  fileFilter,
}).single("screenshot");

export const parseSupportIssueUpload: RequestHandler = (req, res, next) => {
  supportIssueUpload(req, res, (error: unknown) => {
    if (error instanceof multer.MulterError) {
      const tooLarge = error.code.startsWith("LIMIT_") && error.code !== "LIMIT_UNEXPECTED_FILE";
      res.status(tooLarge ? 413 : 400).json({
        success: false, error: tooLarge ? "Support report upload exceeds its limit." : "Invalid Support report attachment.",
      });
      return;
    }
    if (error instanceof Error && (
      error.message === "Unexpected end of form" || error.message === "Multipart: Boundary not found"
      || error.message === "Malformed part header" || error.message === "Unsupported screenshot format"
    )) {
      res.status(400).json({ success: false, error: "Invalid Support report upload. Please try attaching the report again." });
      return;
    }
    next(error);
  });
};

export const resolveSupportIssueUploadPath = (fileName: string) => path.resolve(uploadsRoot, fileName);
export const supportIssueUploadsDirectory = uploadsRoot;
