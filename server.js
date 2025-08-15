const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const Joi = require("joi");
const { JSDOM } = require("jsdom");
const createDOMPurify = require("dompurify");
require("dotenv").config();

const app = express();
app.use(cors());
app.use(express.json());

mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log("Connected to MongoDB Atlas"))
  .catch(err => {
    console.error("MongoDB connection error:", err);
    console.log("Connection string used:", process.env.MONGO_URI); // Add this
  });

mongoose.connection.once("open", () => {
  console.log("MongoDB connection is open");
});

const complaintSchema = new mongoose.Schema({
  title: String,
  desc: String,
  visibility: String,
  status: { type: String, default: "pending" },
  likes: { type: Number, default: 0 },
  likedFingerprints: { type: [String], default: [] },
  createdAt: { type: Date, default: Date.now },
});

const Complaint = mongoose.model("Complaint", complaintSchema);

const window = new JSDOM("").window;
const DOMPurify = createDOMPurify(window);

const complaintValidationSchema = Joi.object({
  title: Joi.string().max(200).required(),
  desc: Joi.string().max(1000).required(),
  visibility: Joi.string().valid("public", "private").required(),
});

function verifyAdmin(req, res, next) {
  const token = req.headers["authorization"];
  if (!token) return res.status(403).json({ success: false, message: "No token provided" });
  jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
    if (err) return res.status(401).json({ success: false, message: "Invalid token" });
    req.admin = decoded;
    next();
  });
}

app.post("/api/admin/login", async (req, res) => {
  const { password } = req.body;
  const isMatch = await bcrypt.compare(password, process.env.ADMIN_HASH);
  if (!isMatch) return res.status(401).json({ success: false, message: "Invalid password" });
  const token = jwt.sign({ role: "admin" }, process.env.JWT_SECRET, { expiresIn: "2h" });
  res.json({ success: true, token });
});

app.use((req, res, next) => {
  const fpHeader = req.headers["fingerprint"];
  if (fpHeader) {
    req.fingerprint = fpHeader;
  } else {
    const fingerprintData = `${req.ip}-${req.headers["user-agent"]}-${req.headers["accept-language"]}`;
    req.fingerprint = crypto.createHash("md5").update(fingerprintData).digest("hex");
  }
  next();
});

app.post("/complaints", async (req, res) => {
  try {
    const { error, value } = complaintValidationSchema.validate(req.body);
    if (error) return res.status(400).json({ success: false, error: error.details[0].message });
    const sanitizedTitle = DOMPurify.sanitize(value.title);
    const sanitizedDesc = DOMPurify.sanitize(value.desc);
    const status = value.visibility === "public" ? "pending" : "private";
    const newComplaint = new Complaint({
      title: sanitizedTitle,
      desc: sanitizedDesc,
      visibility: value.visibility,
      status,
    });
    const saved = await newComplaint.save();
    res.json({ success: true, complaint: saved });
  } catch (err) {
    res.status(500).json({ success: false, error: "Internal server error" });
  }
});

app.get("/complaints", async (req, res) => {
  try {
    const status = req.query.status;
    if (!status) return res.status(400).json({ error: "Status query parameter is required" });
    const complaints = await Complaint.find({ status }).sort({ createdAt: -1 });
    res.json(complaints);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.patch("/complaints/:id/approve", verifyAdmin, async (req, res) => {
  try {
    const updated = await Complaint.findByIdAndUpdate(
      req.params.id,
      { status: "approved", visibility: "public" },
      { new: true }
    );
    res.json({ success: true, complaint: updated });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.patch("/complaints/:id/reject", verifyAdmin, async (req, res) => {
  try {
    const updated = await Complaint.findByIdAndUpdate(
      req.params.id,
      { status: "rejected" },
      { new: true }
    );
    res.json({ success: true, complaint: updated });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.post("/complaints/:id/like", async (req, res) => {
  try {
    const { id } = req.params;
    const { fingerprint } = req;
    const complaint = await Complaint.findById(id);
    if (!complaint) return res.status(404).json({ success: false, message: "Complaint not found" });
    const hasLiked = complaint.likedFingerprints.includes(fingerprint);
    if (hasLiked) {
      complaint.likes -= 1;
      complaint.likedFingerprints = complaint.likedFingerprints.filter(fp => fp !== fingerprint);
    } else {
      complaint.likes += 1;
      complaint.likedFingerprints.push(fingerprint);
    }
    await complaint.save();
    res.json({ success: true, likes: complaint.likes, hasLiked: !hasLiked });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.get("/complaints/public", async (req, res) => {
  try {
    const publicComplaints = await Complaint.find({ visibility: "public", status: "approved" }).sort({ createdAt: -1 });
    res.json(publicComplaints);
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.listen(5000, () => console.log("Server running on http://localhost:5000"));
