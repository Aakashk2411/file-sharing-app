const express = require("express");
const multer = require("multer");
const { v4: uuidv4 } = require("uuid");
const path = require("path");
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const fs = require("fs");
const sqlite3 = require("sqlite3").verbose();

const app = express();
const PORT = process.env.PORT || 3000;


// 🔐 Encryption setup
const algorithm = "aes-256-cbc";
const secretKey = crypto
  .createHash("sha256")
  .update("my_super_secret_key")
  .digest();

// Middleware
app.use(express.static("templates"));
app.use(express.urlencoded({ extended: true }));

// 🗄️ SQLite DB
const db = new sqlite3.Database("files.db", (err) => {
  if (err) console.error(err.message);
  console.log("Connected to SQLite database");
});

// Create table
db.run(`
  CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    path TEXT,
    originalName TEXT,
    password TEXT,
    iv TEXT,
    expiresAt INTEGER,
    downloaded INTEGER
  )
`);

// 📂 File storage
const storage = multer.diskStorage({
  destination: "uploads/",
  filename: (req, file, cb) => {
    const uniqueName = uuidv4() + path.extname(file.originalname);
    cb(null, uniqueName);
  },
});

const upload = multer({ storage });

// =======================
// 📤 Upload Route
// =======================
app.post("/upload", upload.single("file"), async (req, res) => {
  const fileId = uuidv4();
  const password = req.body.password;
  const expiryMinutes = parseInt(req.body.expiry) || 5;

  let hashedPassword = null;
  if (password) {
    hashedPassword = await bcrypt.hash(password, 10);
  }

  // 🔐 Encrypt file
  const iv = crypto.randomBytes(16);

  const input = fs.createReadStream(req.file.path);
  const encryptedPath = req.file.path + ".enc";
  const output = fs.createWriteStream(encryptedPath);

  const cipher = crypto.createCipheriv(algorithm, secretKey, iv);

  input.pipe(cipher).pipe(output);

  output.on("finish", () => {
    fs.unlinkSync(req.file.path);

    // ✅ SAVE TO SQLITE
    db.run(
      `INSERT INTO files (id, path, originalName, password, iv, expiresAt, downloaded)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        fileId,
        encryptedPath,
        req.file.originalname,
        hashedPassword,
        iv.toString("hex"),
        Date.now() + expiryMinutes * 60 * 1000,
        0,
      ]
    );

    const downloadLink = `http://localhost:${PORT}/file/${fileId}`;
    res.json({
  downloadLink,
  expiresAt: Date.now() + expiryMinutes * 60 * 1000
});
  });
});

// =======================
// 📥 GET Download Route
// =======================
app.get("/file/:id", (req, res) => {
  db.get(`SELECT * FROM files WHERE id = ?`, [req.params.id], (err, fileData) => {
    if (!fileData) return res.status(404).send("File not found");

    if (Date.now() > fileData.expiresAt) {
      return res.send("⏳ Link expired");
    }

    if (fileData.downloaded) {
      return res.send("⚠️ Link already used");
    }

    if (fileData.password) {
      return res.send(`
        <h2>Enter Password</h2>
        <form method="POST" action="/file/${req.params.id}">
          <input type="password" name="password" required />
          <button type="submit">Download</button>
        </form>
      `);
    }

    // mark as downloaded
    db.run(`UPDATE files SET downloaded = 1 WHERE id = ?`, [req.params.id]);

    decryptAndDownload(fileData, res);
  });
});

// =======================
// 🔐 POST Password Check
// =======================
app.post("/file/:id", (req, res) => {
  db.get(`SELECT * FROM files WHERE id = ?`, [req.params.id], async (err, fileData) => {
    if (!fileData) return res.status(404).send("File not found");

    if (Date.now() > fileData.expiresAt) {
      return res.send("⏳ Link expired");
    }

    if (fileData.downloaded) {
      return res.send("⚠️ Link already used");
    }

    const isMatch = await bcrypt.compare(req.body.password, fileData.password);

    if (!isMatch) return res.send("❌ Wrong password");

    db.run(`UPDATE files SET downloaded = 1 WHERE id = ?`, [req.params.id]);

    decryptAndDownload(fileData, res);
  });
});

// =======================
// 🔓 Decryption Function
// =======================
function decryptAndDownload(fileData, res) {
  const iv = Buffer.from(fileData.iv, "hex");

  const input = fs.createReadStream(fileData.path);
  const decipher = crypto.createDecipheriv(algorithm, secretKey, iv);

  res.setHeader(
    "Content-Disposition",
    `attachment; filename="${fileData.originalName}"`
  );

  input.pipe(decipher).pipe(res);
}

// =======================
// 🧹 Auto Delete Expired Files
// =======================
setInterval(() => {
  const now = Date.now();

  db.all(`SELECT * FROM files`, (err, rows) => {
    rows.forEach((file) => {
      if (now > file.expiresAt) {
        fs.unlink(file.path, () => {});
        db.run(`DELETE FROM files WHERE id = ?`, [file.id]);
        console.log("Deleted expired file:", file.id);
      }
    });
  });
}, 60000);

// =======================
// 🚀 Start Server
// =======================
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});