require("dotenv").config();

const express = require("express");
const cors = require("cors");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
const PORT = Number(process.env.PORT) || 3001;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET must be configured with at least 32 characters.");
}

const uploadDirectory = path.join(__dirname, "uploads");
const metadataFile = path.join(__dirname, "files.json");
const publicKeysFile = path.join(__dirname, "public-keys.json");
const revokedTokensFile = path.join(__dirname, "revoked-tokens.json");

fs.mkdirSync(uploadDirectory, { recursive: true });

app.use(
  cors({
    origin: [
      "http://localhost:5173",
      "http://localhost:5174",
      "http://localhost:5175",
    ],
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);
app.use(express.json({ limit: "1mb" }));

const MAX_FILE_SIZE = 25 * 1024 * 1024;
const ENCRYPTION_ALGORITHM =
  "ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM";

function readJsonArray(filePath, label) {
  try {
    if (!fs.existsSync(filePath)) return [];
    const value = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return Array.isArray(value) ? value : [];
  } catch (error) {
    console.error(`${label} read error:`, error.message);
    return [];
  }
}

function writeJsonArray(filePath, value, label) {
  try {
    fs.writeFileSync(filePath, JSON.stringify(value, null, 2), "utf8");
    return true;
  } catch (error) {
    console.error(`${label} save error:`, error.message);
    return false;
  }
}

function readFiles() {
  return readJsonArray(metadataFile, "File metadata");
}

function saveFiles(files) {
  return writeJsonArray(metadataFile, files, "File metadata");
}

function readPublicKeys() {
  return readJsonArray(publicKeysFile, "Public keys");
}

function readRevokedTokens() {
  return readJsonArray(revokedTokensFile, "Revoked tokens");
}

function isTokenRevoked(jti) {
  if (!jti) return false;
  return readRevokedTokens().some((item) => item.jti === jti);
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({
      success: false,
      message: "Authentication required. Please log in.",
    });
  }

  const token = authHeader.slice("Bearer ".length).trim();

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    if (
      !decoded ||
      typeof decoded.userId !== "string" ||
      !/^[a-zA-Z0-9_-]{3,64}$/.test(decoded.userId)
    ) {
      return res.status(401).json({
        success: false,
        message: "Invalid authentication token.",
      });
    }

    if (isTokenRevoked(decoded.jti)) {
      return res.status(401).json({
        success: false,
        message: "This session has ended. Please log in again.",
      });
    }

    req.user = {
      userId: decoded.userId,
      issuedAt: decoded.iat || null,
      expiresAt: decoded.exp || null,
      tokenId: decoded.jti || null,
    };

    req.authToken = token;
    next();
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: "Session expired or invalid. Please log in again.",
    });
  }
}

function getConfiguredAccounts() {
  return [
    {
      username: (process.env.DEMO_USERNAME || "").trim(),
      passwordHash: (process.env.DEMO_PASSWORD_HASH || "").trim(),
    },
    {
      username: (process.env.RECIPIENT_USERNAME || "").trim(),
      passwordHash: (process.env.RECIPIENT_PASSWORD_HASH || "").trim(),
    },
  ].filter((account) => account.username && account.passwordHash);
}

function safeDateFromUnix(seconds) {
  return seconds ? new Date(seconds * 1000).toISOString() : null;
}

// -----------------------------------------------------------------------------
// HEALTH CHECK
// -----------------------------------------------------------------------------

app.get("/api/health", (req, res) => {
  return res.json({
    success: true,
    message: "KyberVault backend is running",
    port: PORT,
  });
});

// -----------------------------------------------------------------------------
// AUTHENTICATION
// -----------------------------------------------------------------------------

app.post("/api/auth/login", async (req, res) => {
  try {
    const username =
      typeof req.body?.username === "string"
        ? req.body.username.trim()
        : "";
    const password =
      typeof req.body?.password === "string" ? req.body.password : "";

    if (!username || !password) {
      return res.status(400).json({
        success: false,
        message: "Username and password are required.",
      });
    }

    const accounts = getConfiguredAccounts();
    const account = accounts.find(
      (item) => item.username.toLowerCase() === username.toLowerCase()
    );

    if (!account) {
      return res.status(401).json({
        success: false,
        message: "Invalid username or password.",
      });
    }

    let passwordMatches = false;
    try {
      passwordMatches = await bcrypt.compare(password, account.passwordHash);
    } catch (compareError) {
      console.error("Password hash comparison failed:", compareError.message);
    }

    if (!passwordMatches) {
      return res.status(401).json({
        success: false,
        message: "Invalid username or password.",
      });
    }

    const tokenId = crypto.randomUUID();
    const token = jwt.sign(
      { userId: account.username, jti: tokenId },
      JWT_SECRET,
      { expiresIn: "1h" }
    );

    return res.json({
      success: true,
      message: "Login successful.",
      token,
      user: { userId: account.username, username: account.username },
    });
  } catch (error) {
    console.error("Login error:", error.message);
    return res.status(500).json({
      success: false,
      message: "Login could not be completed.",
    });
  }
});

app.post("/api/auth/logout", authenticateToken, (req, res) => {
  if (req.user.tokenId) {
    const revoked = readRevokedTokens();
    const alreadyRevoked = revoked.some(
      (item) => item.jti === req.user.tokenId
    );

    if (!alreadyRevoked) {
      revoked.push({
        jti: req.user.tokenId,
        userId: req.user.userId,
        revokedAt: new Date().toISOString(),
      });

      if (!writeJsonArray(revokedTokensFile, revoked, "Revoked tokens")) {
        return res.status(500).json({
          success: false,
          message: "Could not end the session. Please try again.",
        });
      }
    }
  }

  return res.json({
    success: true,
    message: "You have been logged out successfully.",
  });
});

// -----------------------------------------------------------------------------
// SETTINGS
// These endpoints supply the Account Information, Security Configuration,
// and Session Management sections in the KyberVault Settings screen.
// -----------------------------------------------------------------------------

app.get("/api/settings/account", authenticateToken, (req, res) => {
  return res.json({
    success: true,
    account: {
      userId: req.user.userId,
      username: req.user.userId,
      accountType: "KyberVault user",
    },
  });
});

app.get("/api/settings/security", authenticateToken, (req, res) => {
  return res.json({
    success: true,
    security: {
      encryptionAlgorithm: ENCRYPTION_ALGORITHM,
      keyEncapsulation: "ML-KEM-768",
      keyDerivation: "HKDF-SHA-256",
      fileEncryption: "AES-256-GCM",
      integrityAlgorithm: "SHA-256",
      authentication: "JWT Bearer Token",
      privateKeysStoredOnServer: false,
      maximumFileSize: MAX_FILE_SIZE,
    },
  });
});

app.get("/api/settings/session", authenticateToken, (req, res) => {
  return res.json({
    success: true,
    session: {
      userId: req.user.userId,
      issuedAt: safeDateFromUnix(req.user.issuedAt),
      expiresAt: safeDateFromUnix(req.user.expiresAt),
      tokenLifetime: "1 hour",
      active: true,
    },
  });
});

// -----------------------------------------------------------------------------
// ML-KEM-768 PUBLIC KEY MANAGEMENT
// -----------------------------------------------------------------------------

app.post("/api/keys/register", authenticateToken, (req, res) => {
  const userId = req.user.userId;
  const publicKey = req.body?.publicKey;

  if (typeof publicKey !== "string" || !publicKey) {
    return res.status(400).json({
      success: false,
      message: "A public key is required.",
    });
  }

  const keyBytes = Buffer.from(publicKey, "base64");

  if (
    keyBytes.length !== 1184 ||
    keyBytes.toString("base64") !== publicKey
  ) {
    return res.status(400).json({
      success: false,
      message: "Invalid ML-KEM-768 public key encoding or length.",
    });
  }

  try {
    const keys = readPublicKeys();
    const entry = {
      userId,
      publicKey,
      updatedAt: new Date().toISOString(),
    };

    const existingIndex = keys.findIndex((item) => item.userId === userId);
    if (existingIndex >= 0) {
      keys[existingIndex] = entry;
    } else {
      keys.push(entry);
    }

    if (!writeJsonArray(publicKeysFile, keys, "Public keys")) {
      return res.status(500).json({
        success: false,
        message: "Could not save public key.",
      });
    }

    return res.json({
      success: true,
      message: "Public key registered successfully.",
      userId,
    });
  } catch (error) {
    console.error("Public key save error:", error.message);
    return res.status(500).json({
      success: false,
      message: "Could not save public key.",
    });
  }
});

app.get("/api/keys/:userId", authenticateToken, (req, res) => {
  const userId = req.params.userId;

  if (!/^[a-zA-Z0-9_-]{3,64}$/.test(userId)) {
    return res.status(400).json({
      success: false,
      message: "Invalid user ID.",
    });
  }

  const entry = readPublicKeys().find((item) => item.userId === userId);

  if (!entry) {
    return res.status(404).json({
      success: false,
      message: "No public key registered for this user.",
    });
  }

  return res.json({
    success: true,
    userId: entry.userId,
    publicKey: entry.publicKey,
    updatedAt: entry.updatedAt,
  });
});

// -----------------------------------------------------------------------------
// FILE LISTING
// -----------------------------------------------------------------------------

app.get("/api/files", authenticateToken, (req, res) => {
  const userId = req.user.userId;

  const userFiles = readFiles().filter((file) => {
    const isLegacyFile = !file.ownerId && userId === "sender01";
    const isOwner = file.ownerId === userId;
    const isRecipient =
      file.recipientId === userId ||
      file.encryption?.recipientId === userId;

    return isLegacyFile || isOwner || isRecipient;
  });

  return res.json({
    success: true,
    files: userFiles,
  });
});

// -----------------------------------------------------------------------------
// FILE UPLOAD
// -----------------------------------------------------------------------------

const storage = multer.diskStorage({
  destination: (req, file, callback) => {
    callback(null, uploadDirectory);
  },
  filename: (req, file, callback) => {
    callback(null, `${crypto.randomUUID()}.bin`);
  },
});

const upload = multer({
  storage,
  limits: {
    fileSize: MAX_FILE_SIZE,
    files: 1,
  },
});

function handleUpload(req, res, encrypted) {
  upload.single("file")(req, res, (error) => {
    if (error) {
      const message =
        error.code === "LIMIT_FILE_SIZE"
          ? "Maximum file size is 25 MB."
          : error.message;

      return res.status(400).json({
        success: false,
        message,
      });
    }

    if (!req.file) {
      return res.status(400).json({
        success: false,
        message: "Please select a file.",
      });
    }

    let metadata = {};

    if (encrypted) {
      try {
        metadata = JSON.parse(req.body.metadata || "{}");
      } catch (parseError) {
        fs.unlinkSync(req.file.path);
        return res.status(400).json({
          success: false,
          message: "Invalid encryption metadata.",
        });
      }

      const requiredStrings = [
        "kemCiphertext",
        "salt",
        "iv",
        "originalName",
        "mimeType",
      ];

      const valid =
        metadata.algorithm === ENCRYPTION_ALGORITHM &&
        requiredStrings.every(
          (field) =>
            typeof metadata[field] === "string" &&
            metadata[field].length > 0
        ) &&
        typeof metadata.originalSize === "number" &&
        Number.isSafeInteger(metadata.originalSize) &&
        metadata.originalSize >= 0 &&
        metadata.originalSize <= MAX_FILE_SIZE;

      if (!valid) {
        fs.unlinkSync(req.file.path);
        return res.status(400).json({
          success: false,
          message: "Invalid or incomplete encryption metadata.",
        });
      }

      const kemBytes = Buffer.from(metadata.kemCiphertext, "base64");
      const saltBytes = Buffer.from(metadata.salt, "base64");
      const ivBytes = Buffer.from(metadata.iv, "base64");

      if (
        kemBytes.length !== 1088 ||
        saltBytes.length !== 16 ||
        ivBytes.length !== 12 ||
        kemBytes.toString("base64") !== metadata.kemCiphertext ||
        saltBytes.toString("base64") !== metadata.salt ||
        ivBytes.toString("base64") !== metadata.iv
      ) {
        fs.unlinkSync(req.file.path);
        return res.status(400).json({
          success: false,
          message: "Invalid encryption parameter encoding.",
        });
      }

      if (
        metadata.recipientId != null &&
        (typeof metadata.recipientId !== "string" ||
          !/^[a-zA-Z0-9_-]{3,64}$/.test(metadata.recipientId))
      ) {
        fs.unlinkSync(req.file.path);
        return res.status(400).json({
          success: false,
          message: "Invalid recipient user ID.",
        });
      }
    }

    const safeOriginalName = path.basename(
      encrypted ? metadata.originalName : req.file.originalname
    );

    const newFile = encrypted
      ? {
          id: crypto.randomUUID(),
          ownerId: req.user.userId,
          name: safeOriginalName,
          storedName: req.file.filename,
          size: metadata.originalSize,
          encryptedSize: req.file.size,
          mimeType: metadata.mimeType,
          encrypted: true,
          encryption: {
            algorithm: metadata.algorithm,
            integrityAlgorithm: metadata.integrityAlgorithm || "SHA-256",
            sha256: metadata.sha256 || null,
            kemCiphertext: metadata.kemCiphertext,
            salt: metadata.salt,
            iv: metadata.iv,
            originalName: safeOriginalName,
            mimeType: metadata.mimeType,
            recipientId: metadata.recipientId || null,
          },
          ...(metadata.recipientId
            ? { shared: true, recipientId: metadata.recipientId }
            : {}),
          uploadedAt: new Date().toISOString(),
        }
      : {
          id: crypto.randomUUID(),
          ownerId: req.user.userId,
          name: safeOriginalName,
          storedName: req.file.filename,
          size: req.file.size,
          mimeType: req.file.mimetype,
          encrypted: false,
          uploadedAt: new Date().toISOString(),
        };

    const files = readFiles();
    files.unshift(newFile);

    if (!saveFiles(files)) {
      if (fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
      return res.status(500).json({
        success: false,
        message: "Could not save file metadata.",
      });
    }

    return res.status(201).json({
      success: true,
      message: encrypted
        ? "Encrypted file uploaded successfully."
        : "File uploaded successfully.",
      file: newFile,
    });
  });
}

app.post("/api/upload-encrypted", authenticateToken, (req, res) => {
  handleUpload(req, res, true);
});

app.post("/api/upload", authenticateToken, (req, res) => {
  handleUpload(req, res, false);
});

// -----------------------------------------------------------------------------
// FILE DOWNLOAD
// For encrypted records this sends ciphertext; decryption stays in the client.
// -----------------------------------------------------------------------------

app.get("/api/files/:id/download", authenticateToken, (req, res) => {
  const userId = req.user.userId;
  const file = readFiles().find((item) => item.id === req.params.id);

  if (!file) {
    return res.status(404).json({
      success: false,
      message: "File not found.",
    });
  }

  const isLegacyFile = !file.ownerId && userId === "sender01";
  const isOwner = file.ownerId === userId;
  const isRecipient =
    file.recipientId === userId ||
    file.encryption?.recipientId === userId;

  if (!isLegacyFile && !isOwner && !isRecipient) {
    return res.status(403).json({
      success: false,
      message: "You do not have permission to download this file.",
    });
  }

  if (
    typeof file.storedName !== "string" ||
    path.basename(file.storedName) !== file.storedName
  ) {
    return res.status(400).json({
      success: false,
      message: "Invalid stored file reference.",
    });
  }

  const filePath = path.join(uploadDirectory, file.storedName);

  if (!fs.existsSync(filePath)) {
    return res.status(404).json({
      success: false,
      message: "Stored file bytes not found.",
    });
  }

  res.setHeader(
    "Content-Type",
    file.encrypted
      ? "application/octet-stream"
      : file.mimeType || "application/octet-stream"
  );

  const downloadName = file.encrypted
    ? "encrypted-file.bin"
    : path.basename(file.name || "download");

  res.setHeader(
    "Content-Disposition",
    `attachment; filename="${downloadName.replace(/["\r\n]/g, "_")}"`
  );

  return res.sendFile(filePath);
});

// -----------------------------------------------------------------------------
// ERROR HANDLER
// -----------------------------------------------------------------------------

app.use((error, req, res, next) => {
  console.error("Unhandled server error:", error.message);

  if (res.headersSent) return next(error);

  return res.status(500).json({
    success: false,
    message: "An unexpected server error occurred.",
  });
});

app.listen(PORT, () => {
  console.log(`KyberVault backend running at http://localhost:${PORT}`);
  console.log("Upload limit: 25 MB per file");
  console.log("Settings endpoints enabled:");
  console.log("  GET /api/settings/account");
  console.log("  GET /api/settings/security");
  console.log("  GET /api/settings/session");
});
