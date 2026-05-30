import express from "express";
import path from "path";
import crypto from "crypto";
import fs from "fs";
import { createServer as createViteServer } from "vite";

interface ServerConfig {
  token: string;
  secret: string;
  serverUrl: string;
  returnUrl: string;
  callbackUrl: string;
  userId: string;
  balance: number;
  gameUid: string;
}

interface CallbackLog {
  id: string;
  time: string;
  game_uid: string;
  game_round: string;
  member_account: string;
  bet_amount: number;
  win_amount: number;
  previousBalance: number;
  newBalance: number;
  timestamp: string;
}

export const app = express();
const PORT = 3000;

app.use(express.json());

// In-memory profile config
let config: ServerConfig = {
  token: "c6555a70c0ca213d9ba7fbbbeaabe1a5",
  secret: "7d9673c865c4a385e6b4d88c17b10595",
  serverUrl: "https://igamingapis.live/api/v1",
  returnUrl: "https://playzone.com/return",
  callbackUrl: "", // Dynamically generated if possible or set by player
  userId: "101",
  balance: 0,
  gameUid: "737"
};

const callbackLogs: CallbackLog[] = [];
let latestLaunchLog: any = null;

// File DB structures for user registers/login handles
interface DatabaseUser {
  username: string;
  email: string;
  passwordHash: string;
  salt: string;
  avatar: string;
  balance: number;
}

const USERS_FILE_PATH = path.join(process.cwd(), "users.json");

function loadUsers(): DatabaseUser[] {
  try {
    if (fs.existsSync(USERS_FILE_PATH)) {
      const data = fs.readFileSync(USERS_FILE_PATH, "utf8");
      return JSON.parse(data);
    }
  } catch (err) {
    console.error("Failed to load users database, resetting in-memory:", err);
  }
  return [];
}

function saveUsers(users: DatabaseUser[]): void {
  try {
    fs.writeFileSync(USERS_FILE_PATH, JSON.stringify(users, null, 2), "utf8");
  } catch (err) {
    console.error("Failed to persist users to JSON file database:", err);
  }
}

// Help hash passwords securely
function hashPassword(password: string, salt: string): string {
  return crypto.createHmac("sha256", salt).update(password).digest("hex");
}

// AES-256-ECB Encryption helper to match PHP openssl_encrypt
function encryptPayloadECB(data: any, secretKey: string): string {
  let keyBuffer = Buffer.from(secretKey, "utf8");
  // Enforce exactly 32 bytes for AES-256-ECB
  if (keyBuffer.length !== 32) {
    const adjusted = Buffer.alloc(32);
    keyBuffer.copy(adjusted);
    keyBuffer = adjusted;
  }
  const cipher = crypto.createCipheriv("aes-256-ecb", keyBuffer, null);
  cipher.setAutoPadding(true);
  let encrypted = cipher.update(JSON.stringify(data), "utf8", "base64");
  encrypted += cipher.final("base64");
  return encrypted;
}

// 1. Get current integration config
app.get("/api/config", async (req, res) => {
  // Try to grab the real outbound IP of the server dynamically
  let detectedOutboundIp = "34.34.244.144";
  try {
    const ipRes = await fetch("https://api.ipify.org?format=json");
    if (ipRes.ok) {
      const ipData = await ipRes.json();
      if (ipData && ipData.ip) {
        detectedOutboundIp = ipData.ip;
      }
    }
  } catch (err) {
    console.error("Failed to detect real outbound IP:", err);
  }

  // If callback URL is empty, default it dynamically
  const proto = req.headers["x-forwarded-proto"] || "http";
  let appUrl = process.env.APP_URL || `${proto}://${req.headers.host}`;
  if (!config.callbackUrl) {
    config.callbackUrl = `${appUrl}/api/callback`;
  }
  if (config.returnUrl === "https://playzone.com/return" || !config.returnUrl) {
    config.returnUrl = appUrl;
  }
  res.json({
    ...config,
    detectedOutboundIp,
    maskedSecret: config.secret.substring(0, 4) + "*".repeat(Math.max(0, config.secret.length - 8)) + config.secret.substring(config.secret.length - 4)
  });
});

// 2. Set API configuration
app.post("/api/config", (req, res) => {
  const { token, secret, serverUrl, returnUrl, callbackUrl, userId, balance, gameUid } = req.body;
  if (token !== undefined) config.token = token;
  if (secret !== undefined) config.secret = secret;
  if (serverUrl !== undefined) config.serverUrl = serverUrl;
  if (returnUrl !== undefined) config.returnUrl = returnUrl;
  if (callbackUrl !== undefined) config.callbackUrl = callbackUrl;
  if (userId !== undefined) config.userId = String(userId);
  if (balance !== undefined) config.balance = parseFloat(balance);
  if (gameUid !== undefined) config.gameUid = String(gameUid);

  res.json({ success: true, config });
});

// 3. Clear logs
app.post("/api/clear-logs", (req, res) => {
  callbackLogs.length = 0;
  res.json({ success: true });
});

// 4. API Callback logs list
app.get("/api/callback-logs", (req, res) => {
  res.json(callbackLogs);
});

// 4.5 Get latest launch debug log
app.get("/api/launch-log", (req, res) => {
  res.json(latestLaunchLog || { status: "No logs registered yet", timestamp: Date.now() });
});

// 4.6 Auth endpoints (Register / Login database synchronization)
app.post("/api/auth/register", (req, res) => {
  try {
    const { username, email, password } = req.body;
    
    if (!username || !password) {
      return res.status(400).json({ error: "Username and password are required." });
    }

    const trimmedUsername = username.trim().toUpperCase();
    const trimmedEmail = email ? email.trim() : `${trimmedUsername.toLowerCase()}@flybetindia.com`;

    const users = loadUsers();
    
    // Check if user already exists
    const userExists = users.some(u => u.username === trimmedUsername);
    if (userExists) {
      return res.status(400).json({ error: "Username is already registered." });
    }

    const salt = crypto.randomBytes(16).toString("hex");
    const passwordHash = hashPassword(password, salt);
    const avatar = `https://api.dicebear.com/7.x/avataaars/svg?seed=${encodeURIComponent(trimmedUsername)}`;

    const newUser: DatabaseUser = {
      username: trimmedUsername,
      email: trimmedEmail,
      passwordHash,
      salt,
      avatar,
      balance: 50000.00 // Default starting wallet balance
    };

    users.push(newUser);
    saveUsers(users);

    // Auto-login registered user
    config.userId = trimmedUsername;
    config.balance = newUser.balance;

    res.json({ 
      success: true, 
      msg: "Account created successfully!",
      user: {
        username: newUser.username,
        email: newUser.email,
        avatar: newUser.avatar,
        balance: newUser.balance
      } 
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message || "Failed to register user." });
  }
});

app.post("/api/auth/login", (req, res) => {
  try {
    const { username, password } = req.body;
    
    if (!username || !password) {
      return res.status(400).json({ error: "Username and password are required." });
    }

    const trimmedUsername = username.trim().toUpperCase();
    const users = loadUsers();
    
    const user = users.find(u => u.username === trimmedUsername);
    if (!user) {
      return res.status(400).json({ error: "Invalid username or password credentials." });
    }

    const calculatedHash = hashPassword(password, user.salt);
    if (calculatedHash !== user.passwordHash) {
      return res.status(400).json({ error: "Invalid username or password credentials." });
    }

    // Success handshake! Set current session user info
    config.userId = user.username;
    config.balance = user.balance;

    res.json({
      success: true,
      msg: "Secure authentication handshaked!",
      user: {
        username: user.username,
        email: user.email,
        avatar: user.avatar,
        balance: user.balance
      }
    });
  } catch (err: any) {
    res.status(500).json({ error: err.message || "Authentication breakdown." });
  }
});

// 5. Connect and Launch Game API
app.post("/api/launch", async (req, res) => {
  const payload = {
    user_id: parseInt(config.userId) || 101,
    balance: config.balance,
    game_uid: parseInt(config.gameUid) || 737,
    token: config.token,
    timestamp: Date.now(),
    return: config.returnUrl,
    callback: config.callbackUrl
  };

  let launchUrl = "";
  try {
    // Encrypt payload
    const encrypted = encryptPayloadECB(payload, config.secret);
    
    // Formulate final GET launch URL
    launchUrl = `${config.serverUrl}?payload=${encodeURIComponent(encrypted)}&token=${encodeURIComponent(config.token)}`;

    // Invoke SoftAPI Launch Server
    const apiResponse = await fetch(launchUrl);
    const status = apiResponse.status;
    const statusText = apiResponse.statusText;
    const textData = await apiResponse.text();

    // Store in-memory debug log
    latestLaunchLog = {
      timestamp: new Date().toLocaleTimeString(),
      launchUrl: launchUrl.replace(config.secret, "SECRET_HIDDEN"),
      payload: { ...payload, token: "MASKED" },
      statusCode: status,
      statusText: statusText,
      responseBody: textData.substring(0, 1500) // truncate to prevent memory overflow
    };

    console.log(`[iGaming API Request] URL: ${config.serverUrl}, Response Code: ${status}`);

    let data;
    try {
      data = JSON.parse(textData);
    } catch (parseErr) {
      return res.status(500).json({ 
        code: -5, 
        msg: `Received non-JSON response from iGaming API Server (Status: ${status} ${statusText}).`, 
        raw: textData,
        debug: latestLaunchLog
      });
    }

    // Capture success log too
    latestLaunchLog.parsedResponse = data;
    res.json(data);
  } catch (err: any) {
    latestLaunchLog = {
      timestamp: new Date().toLocaleTimeString(),
      launchUrl: launchUrl.substring(0, 200),
      statusCode: 500,
      statusText: "Server Error",
      responseBody: err.message || "Unknown Connection Exception"
    };
    res.status(500).json({ 
      code: -1, 
      msg: err.message || "Internal integration launcher error",
      debug: latestLaunchLog
    });
  }
});

// 6. Callback URL route for SoftAPI integrations (Step 3 implementation)
app.post("/api/callback", (req, res) => {
  try {
    const data = req.body;
    if (!data) {
      return res.status(400).json({
        credit_amount: -1,
        error: "Invalid JSON 无效JSON"
      });
    }

    const game_uid = String(data.game_uid || "");
    const game_round = String(data.game_round || "");
    const member_account = String(data.member_account || "");
    const bet_amount = parseFloat(data.bet_amount ?? 0);
    const win_amount = parseFloat(data.win_amount ?? 0);
    const round_time = String(data.timestamp || "");

    const previousBalance = config.balance;
    // Calculate new wallet balance: deduct initial bet and credit returns/winnings
    const newBalance = previousBalance - bet_amount + win_amount;
    config.balance = Math.max(0, Math.round(newBalance * 100) / 100);

    // Sync balance update to user DB profile
    try {
      const users = loadUsers();
      const lookupAccount = member_account.toUpperCase().trim();
      const userIndex = users.findIndex(u => u.username === lookupAccount);
      if (userIndex !== -1) {
        users[userIndex].balance = config.balance;
        saveUsers(users);
      }
    } catch (saveErr) {
      console.error("Callback failed to persist user balance:", saveErr);
    }

    // Save in callback event monitor pipeline (top is newest)
    callbackLogs.unshift({
      id: crypto.randomUUID(),
      time: new Date().toLocaleTimeString(),
      game_uid,
      game_round,
      member_account,
      bet_amount,
      win_amount,
      previousBalance,
      newBalance: config.balance,
      timestamp: round_time || new Date().toISOString()
    });

    // Make sure we cap the logs length
    if (callbackLogs.length > 50) {
      callbackLogs.pop();
    }

    // Must return updated balance in credit_amount
    res.json({
      credit_amount: config.balance,
      timestamp: Date.now()
    });
  } catch (err: any) {
    res.status(500).json({
      credit_amount: -1,
      error: err.message || "Callback internal logic handler breakdown"
    });
  }
});


// Integrate Vite middleware or Serve static built assets
async function bootstrap() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa"
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  if (process.env.VERCEL) {
    return;
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`[iGaming Aviator Server] Running on http://localhost:${PORT}`);
  });
}

bootstrap();

export default app;
