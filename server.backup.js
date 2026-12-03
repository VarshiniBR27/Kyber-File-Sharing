
const express = require("express");
const cors = require("cors");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = 3001;

const uploadDirectory = path.join(__dirname, "uploads");
const metadataFile = path.join(__dirname, "files.json");

fs.mkdirSync(uploadDirectory, { recursive: true });

app.use(cors({
  origin: ["http://localhost:5173", "http://localhost:5174"]
}));

app.use(express.json());

function readFiles() {
  try {
    if (!fs.existsSync(metadataFile)) return [];
    return JSON.parse(fs.readFileSync(metadataFile, "utf8"));
  } catch (error) {
    console.error("Metadata read error:", error.message);
    return [];
  }
}

function saveFiles(files) {
  fs.writeFileSync(metadataFile, JSON.stringify(files, null, 2));
}

const storage = multer.diskStorage({
  destination: (req, file, callback) => {
    callback(null, uploadDirectory);
  },
  filename: (req, file, callback) => {
    const extension = path.extname(file.originalname).slice(0, 20);
    callback(null, crypto.randomUUID() + extension);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 25 * 1024 * 1024, files: 1 }
});

app.get("/api/health", (req, res) => {
  res.json({ success: true, message: "KyberVault backend is running" });
});

app.get("/api/files", (req, res) => {
  res.json({ success: true, files: readFiles() });
});

app.post("/api/upload", (req, res) => {
  upload.single("file")(req, res, (error) => {
    if (error) {
      const message = error.code === "LIMIT_FILE_SIZE"
        ? "Maximum file size is 25 MB."
        : error.message;

      return res.status(400).json({ success: false, message });
    }

    if (!req.file) {
      return res.status(400).json({
        success: false,
        message: "Please select a file."
      });
    }

    const newFile = {
      id: crypto.randomUUID(),
      name: path.basename(req.file.originalname),
      storedName: req.file.filename,
      size: req.file.size,
      mimeType: req.file.mimetype,
      uploadedAt: new Date().toISOString()
    };

    const files = readFiles();
    files.unshift(newFile);
    saveFiles(files);

    res.status(201).json({
      success: true,
      message: "File uploaded successfully.",
      file: newFile
    });
  });
});

app.listen(PORT, () => {
  console.log(`KyberVault backend running at http://localhost:${PORT}`);
  console.log("Upload limit: 25 MB per file");
});
