import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { SecretsManagerClient, GetSecretValueCommand } from "@aws-sdk/client-secrets-manager";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, GetCommand, PutCommand, QueryCommand } from "@aws-sdk/lib-dynamodb";

const app = express();
app.use(cors());
app.use(express.json({ limit: "1mb" }));

// Load secrets securely from AWS Secrets Manager at startup
const sm = new SecretsManagerClient({ region: "ap-south-1" });
const secretRes = await sm.send(new GetSecretValueCommand({ SecretId: "buildtrack/prod/secrets" }));
const SECRETS = JSON.parse(secretRes.SecretString);

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({ region: "ap-south-1" }));
const TABLE_NAME = SECRETS.DB_TABLE_NAME || "BuildTrackContractorData";
const JWT_SECRET = SECRETS.JWT_SECRET || "buildtrack-default-secret-change-me";

// Verify JWT token so contractors can ONLY access their own data
function verifyAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Unauthorized: Missing token" });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.contractorId = decoded.id;
    next();
  } catch (err) {
    return res.status(401).json({ error: "Unauthorized: Invalid or expired token" });
  }
}

// Health check
app.get("/api/health", (req, res) => res.json({ status: "secure-ok" }));

// --- Contractor Signup ---
app.post("/api/auth/signup", async (req, res) => {
  try {
    const { name, businessName, email, password } = req.body;
    if (!name || !email || !password) {
      return res.status(400).json({ error: "Name, email, and password are required." });
    }
    const normalizedEmail = email.trim().toLowerCase();
    const contractorId = `USER#${normalizedEmail}`;
    const companyName = (businessName || `${name.trim()} Centering Works`).trim();

    // Check if account already exists
    const existing = await ddb.send(new GetCommand({
      TableName: TABLE_NAME,
      Key: { contractorId, recordKey: "AUTH" }
    }));
    if (existing.Item) {
      return res.status(409).json({ error: "An account with this email already exists." });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const now = new Date().toISOString();

    await ddb.send(new PutCommand({
      TableName: TABLE_NAME,
      Item: {
        contractorId,
        recordKey: "AUTH",
        name: name.trim(),
        businessName: companyName,
        email: normalizedEmail,
        passwordHash,
        createdAt: now
      }
    }));

    // Save initial PROFILE settings with their centering contracting name
    await ddb.send(new PutCommand({
      TableName: TABLE_NAME,
      Item: {
        contractorId,
        recordKey: "PROFILE",
        data: {
          businessName: companyName,
          contractorName: name.trim(),
          whatsappNumber: "",
          defaultRate: 600
        },
        updatedAt: now
      }
    }));

    const user = { id: contractorId, name: name.trim(), businessName: companyName, email: normalizedEmail };
    const token = jwt.sign(user, JWT_SECRET, { expiresIn: "30d" });
    res.status(201).json({ token, user });
  } catch (err) {
    console.error("Signup error:", err);
    res.status(500).json({ error: "Failed to create account on server." });
  }
});

// --- Contractor Login ---
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: "Email and password are required." });
    }
    const normalizedEmail = email.trim().toLowerCase();
    const contractorId = `USER#${normalizedEmail}`;

    const out = await ddb.send(new GetCommand({
      TableName: TABLE_NAME,
      Key: { contractorId, recordKey: "AUTH" }
    }));
    const account = out.Item;
    if (!account) {
      return res.status(401).json({ error: "Invalid email or password." });
    }

    const isMatch = await bcrypt.compare(password, account.passwordHash);
    if (!isMatch) {
      return res.status(401).json({ error: "Invalid email or password." });
    }

    const user = {
      id: contractorId,
      name: account.name,
      businessName: account.businessName || `${account.name} Centering Works`,
      email: account.email
    };
    const token = jwt.sign(user, JWT_SECRET, { expiresIn: "30d" });
    res.json({ token, user });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ error: "Login failed on server." });
  }
});

// --- Load all contractor data ---
// --- Load all contractor data (strictly isolated per JWT user) ---
app.get("/api/state", verifyAuth, async (req, res) => {
  try {
    const contractorId = req.contractorId;

    const out = await ddb.send(new QueryCommand({
      TableName: TABLE_NAME,
      KeyConditionExpression: "contractorId = :cid",
      ExpressionAttributeValues: { ":cid": contractorId }
    }));

    const items = out.Items || [];
    const attendance = {};
    items
      .filter(i => i.recordKey.startsWith("WEEK#"))
      .forEach(i => {
        attendance[i.recordKey.replace("WEEK#", "")] = i.data || {};
      });

    res.json({
      settings: items.find(i => i.recordKey === "PROFILE")?.data || {},
      workers: items.find(i => i.recordKey === "WORKERS")?.data || [],
      dayLocks: items.find(i => i.recordKey === "DAY_LOCKS")?.data || {},
      attendance,
      weekAttendance: req.query.weekId
        ? items.find(i => i.recordKey === `WEEK#${req.query.weekId}`)?.data || {}
        : {}
    });
  } catch (err) {
    console.error("GET /api/state error:", err);
    res.status(500).json({ error: "Failed to load data." });
  }
});

// --- Save contractor data ---
// --- Save contractor data (strictly isolated per JWT user) ---
app.put("/api/state", verifyAuth, async (req, res) => {
  try {
    const contractorId = req.contractorId;

    const { settings, workers, dayLocks, weekId, weekAttendance } = req.body;
    const now = new Date().toISOString();

    if (settings) {
      await ddb.send(new PutCommand({
        TableName: TABLE_NAME,
        Item: { contractorId, recordKey: "PROFILE", data: settings, updatedAt: now }
      }));
    }
    if (workers) {
      await ddb.send(new PutCommand({
        TableName: TABLE_NAME,
        Item: { contractorId, recordKey: "WORKERS", data: workers, updatedAt: now }
      }));
    }
    if (dayLocks) {
      await ddb.send(new PutCommand({
        TableName: TABLE_NAME,
        Item: { contractorId, recordKey: "DAY_LOCKS", data: dayLocks, updatedAt: now }
      }));
    }
    if (weekId && weekAttendance) {
      await ddb.send(new PutCommand({
        TableName: TABLE_NAME,
        Item: { contractorId, recordKey: `WEEK#${weekId}`, data: weekAttendance, updatedAt: now }
      }));
    }

    res.json({ ok: true });
  } catch (err) {
    console.error("PUT /api/state error:", err);
    res.status(500).json({ error: "Failed to save data." });
  }
});

app.listen(8080, "127.0.0.1", () => console.log("BuildTrack API running securely on localhost:8080"));
