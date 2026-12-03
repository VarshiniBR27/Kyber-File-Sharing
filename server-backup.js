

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
const PORT = 3001;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error(
    "JWT_SECRET must be configured with at least 32 characters."
  );
}


const uploadDirectory = path.join(__dirname, "uploads");
const metadataFile = path.join(__dirname, "files.json");

fs.mkdirSync(uploadDirectory, { recursive: true });

app.use(
  cors({
    
origin:[
      "http://localhost:5173",
      "http://localhost:5174",
      "http://localhost:5175",
    ],
  })
);

app.use(express.json({ limit: "1mb" }));
// Verify the JWT token sent by the frontend.
function authenticateToken(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({
      success: false,
      message: "Authentication required. Please log in.",
    });
  }

  const token = authHeader.split(" ")[1];

  try {
    const decoded = jwt.verify(token, JWT_SECRET);

    if (!decoded.userId) {
      return res.status(401).json({
        success: false,
        message: "Invalid authentication token.",
      });
    }

    req.user = {
      userId: decoded.userId,
    };

    next();
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: "Session expired or invalid. Please log in again.",
    });
  }
}

// Read saved file metadata.
function readFiles() {
  try {
    if (!fs.existsSync(metadataFile)) {
      return [];
    }

    return JSON.parse(fs.readFileSync(metadataFile, "utf8"));
  } catch (error) {
    console.error("Metadata read error:", error.message);
    return [];
  }
}

// Save file metadata without changing existing records.
function saveFiles(files) {
  fs.writeFileSync(metadataFile, JSON.stringify(files, null, 2));
}
// Persistent user account storage.
const usersFile = path.join(__dirname, "users.json");

function readUsers() {
  try {
    if (!fs.existsSync(usersFile)) {
      return [];
    }

    const users = JSON.parse(fs.readFileSync(usersFile, "utf8"));
    return Array.isArray(users) ? users : [];
  } catch (error) {
    console.error("User data read error:", error.message);
    throw error;
  }
}

function saveUsers(users) {
  fs.writeFileSync(usersFile, JSON.stringify(users, null, 2));
}

// Store uploaded bytes using a generated filename.
const storage = multer.diskStorage({
  destination: (req, file, callback) => {
    callback(null, uploadDirectory);
  },

  filename: (req, file, callback) => {
    callback(null, crypto.randomUUID() + ".bin");
  },
});

const upload = multer({
  storage,
  limits: {
    fileSize: 25 * 1024 * 1024,
    files: 1,
  },
});

const publicKeysFile = path.join(__dirname, "public-keys.json");

// Save public keys separately from private keys.
// Private keys must never be uploaded to this backend.
function readPublicKeys() {
  try {
    if (!fs.existsSync(publicKeysFile)) {
      return [];
    }

    return JSON.parse(fs.readFileSync(publicKeysFile, "utf8"));
  } catch (error) {
    console.error("Public key read error:", error.message);
    return [];
  }
}

// Register or update a user's ML-KEM-768 public key.
app.post(
  "/api/keys/register",
  authenticateToken,
  (req, res) => {
 const userId = req.user.userId;
const { publicKey } = req.body || {};

  if (
    typeof userId !== "string" ||
    !/^[a-zA-Z0-9_-]{3,64}$/.test(userId)
  ) {
    return res.status(400).json({
      success: false,
      message: "User ID must be 3–64 letters, numbers, underscores, or hyphens.",
    });
  }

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
    const existingIndex = keys.findIndex(
      (item) => item.userId === userId
    );

    const entry = {
      userId,
      publicKey,
      updatedAt: new Date().toISOString(),
    };

    if (existingIndex >= 0) {
      keys[existingIndex] = entry;
    } else {
      keys.push(entry);
    }

    fs.writeFileSync(
      publicKeysFile,
      JSON.stringify(keys, null, 2)
    );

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

// Retrieve a recipient's public key by user ID.
app.get(
  "/api/keys/:userId",
  authenticateToken,
  (req, res) => {
  const userId = req.params.userId;

  if (!/^[a-zA-Z0-9_-]{3,64}$/.test(userId)) {
    return res.status(400).json({
      success: false,
      message: "Invalid user ID.",
    });
  }

  const entry = readPublicKeys().find(
    (item) => item.userId === userId
  );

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
app.post("/api/auth/login", async (req, res) => {
  try {
    const { username, password } = req.body || {};

    if (
      typeof username !== "string" ||
      typeof password !== "string" ||
      !process.env.JWT_SECRET
    ) {
      return res.status(400).json({
        success: false,
        message: "Username and password are required."
      });
    }

    const accounts = [
      {
        username: process.env.DEMO_USERNAME,
        passwordHash: process.env.DEMO_PASSWORD_HASH
      },
      {
        username: process.env.RECIPIENT_USERNAME,
        passwordHash: process.env.RECIPIENT_PASSWORD_HASH
      }
    ];
    console.log("LOGIN ACCOUNT CHECK:", {
  sender: process.env.DEMO_USERNAME,
  recipient: process.env.RECIPIENT_USERNAME,
  recipientHashLoaded: Boolean(process.env.RECIPIENT_PASSWORD_HASH)
});

    const account = accounts.find(
      item =>
        item.username &&
        item.passwordHash &&
        item.username === username
    );
    console.log("LOGIN DEBUG:", {
  requestedUsername: username,
  configuredSender: process.env.DEMO_USERNAME,
  configuredRecipient: process.env.RECIPIENT_USERNAME,
  recipientHashLoaded: Boolean(process.env.RECIPIENT_PASSWORD_HASH),
  accountFound: Boolean(account)
});

    if (!account) {
      return res.status(401).json({
        success: false,
        message: "Invalid username or password."
      });
    }

    const passwordMatches = await bcrypt.compare(
      password,
      account.passwordHash
    );
    console.log("PASSWORD MATCH:", passwordMatches);

    if (!passwordMatches) {
      return res.status(401).json({
        success: false,
        message: "Invalid username or password."
      });
    }

    const token = jwt.sign(
      { userId: username },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );

    return res.json({
      success: true,
      message: "Login successful.",
      token,
      user: { userId: username }
    });

  } catch (error) {
    console.error("Login error:", error.message);

    return res.status(500).json({
      success: false,
      message: "Login could not be completed."
    });
  }
});
// Health check.
app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    message: "KyberVault backend is running",
  
  });
});

// List saved file metadata.
app.get("/api/files", authenticateToken, (req, res) => {
  const userId = req.user.userId;

  const userFiles = readFiles().filter((file) => {
    // Existing records without an owner are visible only to sender01.
    const isLegacyFile =
      !file.ownerId && userId === "sender01";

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

// Shared upload handler for encrypted and legacy uploads.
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
      } catch {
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
        metadata.algorithm ===
          "ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM" &&
        requiredStrings.every(
          (field) =>
            typeof metadata[field] === "string" &&
            metadata[field].length > 0
        ) &&
        typeof metadata.originalSize === "number" &&
        Number.isSafeInteger(metadata.originalSize) &&
        metadata.originalSize >= 0 &&
        metadata.originalSize <= 25 * 1024 * 1024;

      if (!valid) {
        fs.unlinkSync(req.file.path);

        return res.status(400).json({
          success: false,
          message: "Invalid or incomplete encryption metadata.",
        });
      }

      // Check expected encoding and length for ML-KEM-768 metadata.
      try {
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
      } catch {
        fs.unlinkSync(req.file.path);

        return res.status(400).json({
          success: false,
          message: "Invalid encryption parameters.",
        });
      }
    }

    const newFile = encrypted
      ? {
          id: crypto.randomUUID(),
          ownerId: req.user.userId,
          name: path.basename(metadata.originalName),
          storedName: req.file.filename,
          size: metadata.originalSize,
          encryptedSize: req.file.size,
          mimeType: metadata.mimeType,
          encrypted: true,
       encryption: {
  algorithm: metadata.algorithm,
  integrityAlgorithm: metadata.integrityAlgorithm || "SHA-256",
  sha256: metadata.sha256,
  kemCiphertext: metadata.kemCiphertext,
  salt: metadata.salt,
  iv: metadata.iv,
  originalName: metadata.originalName,
  mimeType: metadata.mimeType,
  recipientId: metadata.recipientId || null,
},
...(typeof metadata.recipientId === "string" &&
   /^[a-zA-Z0-9_-]{3,64}$/.test(metadata.recipientId)
  ? {
      shared: true,
      recipientId: metadata.recipientId,
    }
  : {}),
uploadedAt: new Date().toISOString(),
        }
      : {
          id: crypto.randomUUID(),
          name: path.basename(req.file.originalname),
          storedName: req.file.filename,
          size: req.file.size,
          mimeType: req.file.mimetype,
          uploadedAt: new Date().toISOString(),
        };

    try {
      const files = readFiles();
      files.unshift(newFile);
      saveFiles(files);
    } catch (saveError) {
      // Remove the new upload if metadata cannot be saved.
      if (fs.existsSync(req.file.path)) {
        fs.unlinkSync(req.file.path);
      }

      console.error("Metadata save error:", saveError.message);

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

// New endpoint for encrypted file uploads.
app.post(
  "/api/upload-encrypted",
  authenticateToken,
  (req, res) => {
    handleUpload(req, res, true);
  }
);

app.post(
  "/api/upload",
  authenticateToken,
  (req, res) => {
    handleUpload(req, res, false);
  }
);

// Download the stored bytes by file ID.
// For encrypted records, this returns ciphertext, not plaintext.
app.get(
  "/api/files/:id/download",
  authenticateToken,
  (req, res) => {
    const userId = req.user.userId;

    const file = readFiles().find(
      (item) => item.id === req.params.id
    );

    if (!file) {
      return res.status(404).json({
        success: false,
        message: "File not found.",
      });
    }

    const isLegacyFile =
      !file.ownerId && userId === "sender01";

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

    const filePath = path.join(
      uploadDirectory,
      file.storedName
    );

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

    res.setHeader(
      "Content-Disposition",
      `attachment; filename="${file.encrypted ? "encrypted-file.bin" : path.basename(file.name)}"`
    );

    return res.sendFile(filePath);
  }
);

app.listen(PORT, () => {
  console.log(`KyberVault backend running at http://localhost:${PORT}`);
  console.log("Upload limit: 25 MB per file");
});
