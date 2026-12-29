import express from "express";
import cors from "cors";
import { SecretsManagerClient, GetSecretValueCommand } from "@aws-sdk/client-secrets-manager";
import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { DynamoDBDocumentClient, PutCommand, QueryCommand } from "@aws-sdk/lib-dynamodb";

const app = express();
app.use(cors());
app.use(express.json({ limit: "1mb" })); // Prevents large-payload DDoS attacks

// Load secrets securely from AWS Secrets Manager at startup
const sm = new SecretsManagerClient({ region: "ap-south-1" });
const secretRes = await sm.send(new GetSecretValueCommand({ SecretId: "buildtrack/prod/secrets" }));
const SECRETS = JSON.parse(secretRes.SecretString);

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({ region: "ap-south-1" }));
const TABLE_NAME = SECRETS.DB_TABLE_NAME;

app.get("/api/health", (req, res) => res.json({ status: "secure-ok" }));

// Load all contractor data (including dayLocks & contractorName inside settings)
app.get("/api/state", async (req, res) => {
  const contractorId = req.headers["x-contractor-id"];
  if (!contractorId) return res.status(401).json({ error: "Unauthorized" });

  const out = await ddb.send(new QueryCommand({
    TableName: TABLE_NAME,
    KeyConditionExpression: "contractorId = :cid",
    ExpressionAttributeValues: { ":cid": contractorId }
  }));

  const items = out.Items || [];
  res.json({
    settings: items.find(i => i.recordKey === "PROFILE")?.data || {},
    workers: items.find(i => i.recordKey === "WORKERS")?.data || [],
    dayLocks: items.find(i => i.recordKey === "DAY_LOCKS")?.data || {},
    weekAttendance: req.query.weekId
      ? items.find(i => i.recordKey === `WEEK#${req.query.weekId}`)?.data || {}
      : {}
  });
});

// Save contractor data (including frozen/unlocked dayLocks)
app.put("/api/state", async (req, res) => {
  const contractorId = req.headers["x-contractor-id"];
  if (!contractorId) return res.status(401).json({ error: "Unauthorized" });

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
});

app.listen(8080, "127.0.0.1", () => console.log("BuildTrack API running securely on localhost:8080"));
