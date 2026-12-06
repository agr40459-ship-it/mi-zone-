const express = require("express");
const http = require("http");
const path = require("path");
const crypto = require("crypto");
const { Server } = require("socket.io");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const session = require("express-session");
const connectPgSimple = require("connect-pg-simple");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: "*", methods: ["GET", "POST"] }
});

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is missing");
}
if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD) {
  throw new Error("Admin credentials are missing");
}
if (!process.env.SESSION_SECRET) {
  throw new Error("SESSION_SECRET is missing in Railway Variables");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost")
    ? false
    : undefined
});

const PgSession = connectPgSimple(session);

app.use(session({
  store: new PgSession({
    pool,
    tableName: "user_sessions",
    createTableIfMissing: true
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: "auto",
    sameSite: "lax",
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));

app.use(express.static(path.join(__dirname, "public")));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false
});

const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false
});

function requirePlayer(req, res, next) {
  if (!req.session.playerId) {
    return res.status(401).json({ error: "يجب تسجيل الدخول أولاً" });
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.isAdmin) {
    return res.status(401).json({ error: "غير مصرح بالدخول" });
  }
  next();
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

// إنشاء جداول قاعدة البيانات
async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS players (
      id SERIAL PRIMARY KEY,
      username VARCHAR(20) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      level INTEGER DEFAULT 1,
      coins INTEGER DEFAULT 0,
      avatar TEXT DEFAULT '',
      is_banned BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS game_settings (
      setting_key VARCHAR(80) PRIMARY KEY,
      setting_value JSONB NOT NULL DEFAULT '{}'::jsonb,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS game_events (
      id SERIAL PRIMARY KEY,
      title VARCHAR(120) NOT NULL,
      description TEXT DEFAULT '',
      reward INTEGER DEFAULT 0,
      starts_at TIMESTAMPTZ,
      ends_at TIMESTAMPTZ,
      active BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  await pool.query(`
    INSERT INTO game_settings (setting_key, setting_value)
    VALUES ('music', '{"enabled":true,"volume":50,"track":""}')
    ON CONFLICT (setting_key) DO NOTHING
  `);

  console.log("MI ZONE database ready");
}

// تسجيل حساب لاعب
app.post("/api/auth/register", loginLimiter, async (req, res) => {
  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");

    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
      return res.status(400).json({
        error: "اسم المستخدم يجب أن يكون 3 إلى 20 حرفاً أو رقماً"
      });
    }

    if (password.length < 8 || password.length > 100) {
      return res.status(400).json({
        error: "كلمة المرور يجب أن تكون 8 أحرف على الأقل"
      });
    }

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO players (username, password_hash)
       VALUES ($1, $2)
       RETURNING id, username, level, coins, avatar`,
      [username, hash]
    );

    req.session.playerId = result.rows[0].id;
    req.session.isAdmin = false;

    res.status(201).json({
      success: true,
      player: result.rows[0]
    });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({ error: "اسم المستخدم مستخدم بالفعل" });
    }
    console.error(error);
    res.status(500).json({ error: "حدث خطأ في إنشاء الحساب" });
  }
});

// تسجيل دخول لاعب
app.post("/api/auth/login", loginLimiter, async (req, res) => {
  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");

    const result = await pool.query(
      "SELECT * FROM players WHERE username = $1",
      [username]
    );

    const player = result.rows[0];

    if (!player || !(await bcrypt.compare(password, player.password_hash))) {
      return res.status(401).json({ error: "اسم المستخدم أو كلمة المرور غير صحيحة" });
    }

    if (player.is_banned) {
      return res.status(403).json({ error: "هذا الحساب موقوف" });
    }

    req.session.playerId = player.id;
    req.session.isAdmin = false;

    res.json({
      success: true,
      player: {
        id: player.id,
        username: player.username,
        level: player.level,
        coins: player.coins,
        avatar: player.avatar
      }
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "تعذر تسجيل الدخول" });
  }
});

// معلومات الحساب الحالي
app.get("/api/auth/me", requirePlayer, async (req, res) => {
  const result = await pool.query(
    `SELECT id, username, level, coins, avatar
     FROM players WHERE id = $1`,
    [req.session.playerId]
  );

  if (!result.rows[0]) {
    return res.status(404).json({ error: "الحساب غير موجود" });
  }

  res.json({ player: result.rows[0] });
});

// تسجيل الخروج
app.post("/api/auth/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({ success: true });
  });
});

// دخول المطور
app.post("/api/admin/login", adminLimiter, (req, res) => {
  const username = String(req.body.username || "");
  const password = String(req.body.password || "");

  const validUser = safeEqual(username, process.env.ADMIN_USERNAME);
  const validPassword = safeEqual(password, process.env.ADMIN_PASSWORD);

  if (!validUser || !validPassword) {
    return res.status(401).json({ error: "بيانات الدخول غير صحيحة" });
  }

  req.session.regenerate(error => {
    if (error) {
      return res.status(500).json({ error: "تعذر إنشاء جلسة الدخول" });
    }

    req.session.isAdmin = true;
    req.session.adminUsername = username;

    res.json({ success: true, username });
  });
});

app.get("/api/admin/me", requireAdmin, (req, res) => {
  res.json({
    authenticated: true,
    username: req.session.adminUsername
  });
});

app.post("/api/admin/logout", requireAdmin, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({ success: true });
  });
});

// عرض اللاعبين للمطور
app.get("/api/admin/players", requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT id, username, level, coins, avatar, is_banned, created_at
      FROM players
      ORDER BY id DESC
      LIMIT 500
    `);
    res.json({ players: result.rows });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "تعذر تحميل اللاعبين" });
  }
});

// تعديل مستوى اللاعب أو عملاته أو حالة الحظر
app.patch("/api/admin/players/:id", requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const { level, coins, is_banned } = req.body;

    if (!Number.isInteger(id) || id < 1) {
      return res.status(400).json({ error: "رقم لاعب غير صحيح" });
    }

    const result = await pool.query(`
      UPDATE players
      SET
        level = COALESCE($1, level),
        coins = COALESCE($2, coins),
        is_banned = COALESCE($3, is_banned)
      WHERE id = $4
      RETURNING id, username, level, coins, is_banned
    `, [
      level === undefined ? null : Math.max(1, Number(level)),
      coins === undefined ? null : Math.max(0, Number(coins)),
      is_banned === undefined ? null : Boolean(is_banned),
      id
    ]);

    if (!result.rows[0]) {
      return res.status(404).json({ error: "اللاعب غير موجود" });
    }

    res.json({ player: result.rows[0] });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "تعذر تعديل اللاعب" });
  }
});

// إعدادات الموسيقى
app.get("/api/admin/music", requireAdmin, async (req, res) => {
  const result = await pool.query(
    "SELECT setting_value FROM game_settings WHERE setting_key = 'music'"
  );
  res.json({ music: result.rows[0]?.setting_value || {} });
});

app.put("/api/admin/music", requireAdmin, async (req, res) => {
  const enabled = Boolean(req.body.enabled);
  const volume = Math.max(0, Math.min(100, Number(req.body.volume ?? 50)));
  const track = String(req.body.track || "").slice(0, 500);

  const music = { enabled, volume, track };

  await pool.query(`
    INSERT INTO game_settings (setting_key, setting_value, updated_at)
    VALUES ('music', $1, NOW())
    ON CONFLICT (setting_key)
    DO UPDATE SET setting_value = $1, updated_at = NOW()
  `, [JSON.stringify(music)]);

  res.json({ success: true, music });
});

// الفعاليات
app.get("/api/admin/events", requireAdmin, async (req, res) => {
  const result = await pool.query(
    "SELECT * FROM game_events ORDER BY created_at DESC LIMIT 200"
  );
  res.json({ events: result.rows });
});

app.post("/api/admin/events", requireAdmin, async (req, res) => {
  const title = String(req.body.title || "").trim().slice(0, 120);
  const description = String(req.body.description || "").slice(0, 3000);
  const reward = Math.max(0, Number(req.body.reward || 0));
  const startsAt = req.body.starts_at || null;
  const endsAt = req.body.ends_at || null;

  if (!title) {
    return res.status(400).json({ error: "اكتب اسم الفعالية" });
  }

  const result = await pool.query(`
    INSERT INTO game_events
      (title, description, reward, starts_at, ends_at, active)
    VALUES ($1, $2, $3, $4, $5, FALSE)
    RETURNING *
  `, [title, description, reward, startsAt, endsAt]);

  res.status(201).json({ event: result.rows[0] });
});

app.patch("/api/admin/events/:id", requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const active = Boolean(req.body.active);

  const result = await pool.query(
    "UPDATE game_events SET active = $1 WHERE id = $2 RETURNING *",
    [active, id]
  );

  if (!result.rows[0]) {
    return res.status(404).json({ error: "الفعالية غير موجودة" });
  }

  res.json({ event: result.rows[0] });
});

app.delete("/api/admin/events/:id", requireAdmin, async (req, res) => {
  const result = await pool.query(
    "DELETE FROM game_events WHERE id = $1 RETURNING id",
    [Number(req.params.id)]
  );

  if (!result.rows[0]) {
    return res.status(404).json({ error: "الفعالية غير موجودة" });
  }

  res.json({ success: true });
});

// حالة السيرفر
app.get("/health", (req, res) => {
  res.json({ status: "ok", game: "MI ZONE" });
});

// Multiplayer الحالي - غرفة واحدة بحد 20 لاعباً
const rooms = new Map();
const MAX_PLAYERS = 20;

io.on("connection", socket => {
  socket.on("joinGame", playerName => {
    if (socket.data.room) return;

    const roomName = "disouq-city";
    let players = rooms.get(roomName);

    if (!players) {
      players = new Map();
      rooms.set(roomName, players);
    }

    if (players.size >= MAX_PLAYERS) {
      socket.emit("roomFull");
      return;
    }

    const player = {
      id: socket.id,
      name: String(playerName || "Player").slice(0, 20),
      x: 0,
      y: 0,
      z: 0,
      rotation: 0
    };

    players.set(socket.id, player);
    socket.data.room = roomName;
    socket.join(roomName);

    socket.emit("joinedGame", {
      id: socket.id,
      players: Array.from(players.values()).filter(p => p.id !== socket.id)
    });

    socket.to(roomName).emit("playerJoined", player);
  });

  socket.on("playerMove", position => {
    const roomName = socket.data.room;
    if (!roomName || !position) return;

    const players = rooms.get(roomName);
    const player = players?.get(socket.id);
    if (!player) return;

    const x = Number(position.x);
    const z = Number(position.z);
    const rotation = Number(position.rotation);

    if (![x, z, rotation].every(Number.isFinite)) return;
    if (Math.abs(x) > 10000 || Math.abs(z) > 10000) return;

    player.x = x;
    player.z = z;
    player.rotation = rotation;

    socket.to(roomName).emit("playerMoved", {
      id: socket.id,
      x,
      z,
      rotation
    });
  });

  socket.on("disconnect", () => {
    const roomName = socket.data.room;
    if (!roomName) return;

    const players = rooms.get(roomName);
    if (!players) return;

    players.delete(socket.id);
    socket.to(roomName).emit("playerLeft", socket.id);

    if (players.size === 0) rooms.delete(roomName);
  });
});

// تشغيل السيرفر بعد التأكد من قاعدة البيانات
async function startServer() {
  try {
    await initializeDatabase();

    const PORT = process.env.PORT || 3000;
    server.listen(PORT, "0.0.0.0", () => {
      console.log("MI ZONE server running on port " + PORT);
    });
  } catch (error) {
    console.error("Database startup failed:", error);
    process.exit(1);
  }
}

startServer();
