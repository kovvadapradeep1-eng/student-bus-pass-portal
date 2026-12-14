require("dotenv").config();
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const nodemailer = require("nodemailer");

const app = express();
const PORT = process.env.PORT || 3000;
const dataDir = path.join(__dirname, "data");
const uploadDir = path.join(__dirname, "private_uploads");
fs.mkdirSync(dataDir, { recursive: true });
fs.mkdirSync(uploadDir, { recursive: true });

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));
app.use(express.json({ limit: "20kb" }));
app.use(session({
  secret: process.env.SESSION_SECRET || "development-only-change-this-secret",
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production", maxAge: 30 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, "public")));

const db = new Database(path.join(dataDir, "buspass.db"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS applications (
 id TEXT PRIMARY KEY, student_name TEXT NOT NULL, school TEXT NOT NULL, class_name TEXT NOT NULL,
 aadhaar_last4 TEXT NOT NULL, city TEXT NOT NULL, mandal TEXT NOT NULL,
 father_name TEXT NOT NULL, mother_name TEXT NOT NULL, email TEXT NOT NULL, phone TEXT NOT NULL,
 photo_name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Pending', officer_note TEXT DEFAULT '',
 created_at TEXT NOT NULL
);
`);
const storage = multer.diskStorage({
 destination: (_, __, cb) => cb(null, uploadDir),
 filename: (_, file, cb) => cb(null, crypto.randomUUID() + path.extname(file.originalname).toLowerCase())
});
const upload = multer({
 storage,
 limits: { fileSize: 2 * 1024 * 1024 },
 fileFilter: (_, file, cb) => {
   const ok = ["image/jpeg", "image/png", "image/webp"].includes(file.mimetype);
   cb(ok ? null : new Error("Upload JPG, PNG or WEBP image only."), ok);
 }
});
const submitLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false });

function clean(v) { return String(v || "").trim().replace(/[<>]/g, "").slice(0, 120); }
function requireOfficer(req, res, next) {
  if (!req.session.officer) return res.redirect("/officer-login.html");
  next();
}
function transporter() {
  if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASS) return null;
  return nodemailer.createTransport({
    host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587),
    secure: String(process.env.SMTP_SECURE).toLowerCase() === "true",
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  });
}
async function sendEmail(to, subject, text) {
  const mailer = transporter();
  if (!mailer || !to) return;
  await mailer.sendMail({ from: process.env.FROM_EMAIL || process.env.SMTP_USER, to, subject, text });
}

app.post("/api/applications", submitLimiter, upload.single("photo"), async (req, res) => {
  try {
    const fields = ["studentName","school","className","aadhaarLast4","city","mandal","fatherName","motherName","email","phone"];
    const v = Object.fromEntries(fields.map(k => [k, clean(req.body[k])]));
    if (fields.some(k => !v[k]) || !/^\d{4}$/.test(v.aadhaarLast4) || !req.file ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v.email) || !/^[0-9+\-\s]{8,15}$/.test(v.phone)) {
      if (req.file) fs.unlinkSync(req.file.path);
      return res.status(400).send("Please complete all fields correctly and upload a photo. Aadhaar field accepts last four digits only.");
    }
    if (req.body.guardianConsent !== "yes") {
      fs.unlinkSync(req.file.path);
      return res.status(400).send("Parent/guardian consent is required.");
    }
    const id = "BP" + Date.now().toString().slice(-8) + crypto.randomBytes(2).toString("hex").toUpperCase();
    db.prepare(`INSERT INTO applications
      (id,student_name,school,class_name,aadhaar_last4,city,mandal,father_name,mother_name,email,phone,photo_name,created_at)
      VALUES (@id,@student_name,@school,@class_name,@aadhaar_last4,@city,@mandal,@father_name,@mother_name,@email,@phone,@photo_name,@created_at)`)
      .run({ id, student_name:v.studentName, school:v.school, class_name:v.className,
        aadhaar_last4:v.aadhaarLast4, city:v.city, mandal:v.mandal, father_name:v.fatherName,
        mother_name:v.motherName, email:v.email, phone:v.phone, photo_name:req.file.filename,
        created_at:new Date().toISOString() });
    try {
      await sendEmail(v.email, "Bus pass renewal application received",
        `Your application ${id} has been received. Current status: Pending. Keep this ID for tracking.`);
      if (process.env.OFFICE_EMAIL) await sendEmail(process.env.OFFICE_EMAIL, "New bus pass renewal application",
        `A new application ${id} has been submitted. Sign in to the officer portal to review it.`);
    } catch (e) { console.error("Email notification failed:", e.message); }
    res.send(`<main class="result"><h1>Application submitted</h1><p>Your application ID is:</p><strong>${id}</strong><p>Save this ID to track your renewal.</p><a href="/">Return home</a></main>`);
  } catch (e) {
    console.error(e);
    res.status(500).send("Unable to submit application. Please try again.");
  }
});

app.get("/api/track/:id", (req, res) => {
  const row = db.prepare("SELECT id, status, created_at FROM applications WHERE id = ?").get(clean(req.params.id));
  if (!row) return res.status(404).json({ error: "Application not found." });
  res.json(row);
});

app.post("/api/officer/login", (req, res) => {
  const username = process.env.ADMIN_USERNAME || "officer";
  const password = process.env.ADMIN_PASSWORD;
  if (!password || req.body.username !== username || req.body.password !== password) {
    return res.status(401).send("Invalid credentials. Configure ADMIN_USERNAME and ADMIN_PASSWORD in .env.");
  }
  req.session.officer = true;
  res.redirect("/officer.html");
});
app.post("/api/officer/logout", requireOfficer, (req, res) => req.session.destroy(() => res.redirect("/")));
app.get("/api/officer/applications", requireOfficer, (req, res) => {
  const rows = db.prepare(`SELECT id,student_name,school,class_name,aadhaar_last4,city,mandal,
    father_name,mother_name,email,phone,photo_name,status,officer_note,created_at
    FROM applications ORDER BY created_at DESC`).all();
  res.json(rows);
});
app.get("/api/officer/photo/:id", requireOfficer, (req, res) => {
  const row = db.prepare("SELECT photo_name FROM applications WHERE id=?").get(clean(req.params.id));
  if (!row) return res.sendStatus(404);
  const file = path.join(uploadDir, path.basename(row.photo_name));
  if (!fs.existsSync(file)) return res.sendStatus(404);
  res.type(path.extname(file)).sendFile(file);
});
app.post("/api/officer/application/:id/status", requireOfficer, async (req, res) => {
  const status = ["Pending","Under Review","Approved","Rejected"].includes(req.body.status) ? req.body.status : null;
  const note = clean(req.body.note || "");
  if (!status) return res.status(400).json({ error: "Invalid status." });
  const row = db.prepare("SELECT * FROM applications WHERE id=?").get(clean(req.params.id));
  if (!row) return res.sendStatus(404);
  db.prepare("UPDATE applications SET status=?, officer_note=? WHERE id=?").run(status, note, row.id);
  try {
    await sendEmail(row.email, `Bus pass application ${status}`, `Application ${row.id} status: ${status}.\nOfficer note: ${note || "No additional note."}`);
  } catch (e) { console.error("Email notification failed:", e.message); }
  res.json({ ok: true });
});
app.use((err, req, res, next) => {
  console.error(err.message);
  res.status(400).send(err.message || "Request error");
});
app.listen(PORT, () => console.log(`Bus Pass Portal running at http://localhost:${PORT}`));
