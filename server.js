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

// ==========================================
// MI ZONE - PRODUCTION SERVER
// ==========================================

const app = express();
const server = http.createServer(app);

app.set("trust proxy", 1);

const io = new Server(server, {
  // اللعبة مستضافة على نفس النطاق؛ لا نحتاج CORS مفتوحًا.
  serveClient: true
});

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(express.json({ limit: "1mb" }));

// ==========================================
// ENVIRONMENT
// ==========================================

for (const key of [
  "DATABASE_URL",
  "ADMIN_USERNAME",
  "ADMIN_PASSWORD",
  "SESSION_SECRET"
]) {
  if (!process.env[key]) {
    throw new Error(`${key} is missing`);
  }
}

// ==========================================
// DATABASE
// ==========================================

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost")
    ? false
    : undefined,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

pool.on("error", error => {
  console.error("PostgreSQL pool error:", error);
});

// ==========================================
// SESSION
// ==========================================

const PgSession = connectPgSimple(session);

const sessionMiddleware = session({
  name: "mi_zone.sid",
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
});

app.use(sessionMiddleware);

// مشاركة جلسة تسجيل الدخول مع Socket.IO
io.engine.use(sessionMiddleware);

// ==========================================
// BASIC REQUEST PROTECTION
// ==========================================

app.use((req, res, next) => {
  const unsafe = ["POST", "PUT", "PATCH", "DELETE"];

  if (
    req.path.startsWith("/api/") &&
    unsafe.includes(req.method)
  ) {
    const origin = req.get("origin");

    if (origin) {
      try {
        const requestOrigin = new URL(origin).origin;
        const expectedOrigin = `${req.protocol}://${req.get("host")}`;

        if (requestOrigin !== expectedOrigin) {
          return res.status(403).json({
            error: "الطلب من مصدر غير مسموح"
          });
        }
      } catch {
        return res.status(403).json({
          error: "مصدر الطلب غير صالح"
        });
      }
    }

    if (req.get("sec-fetch-site") === "cross-site") {
      return res.status(403).json({
        error: "الطلب غير مسموح"
      });
    }
  }

  next();
});

// ==========================================
// STATIC FILES
// ==========================================

app.use(express.static(path.join(__dirname, "public")));

// ==========================================
// RATE LIMITING
// ==========================================

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "محاولات كثيرة. حاول لاحقاً." }
});

const guestLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "محاولات دخول الضيف كثيرة. حاول لاحقاً." }
});

const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "محاولات كثيرة. حاول لاحقاً." }
});

// ==========================================
// HELPERS
// ==========================================

function requirePlayer(req, res, next) {
  if (!req.session.playerId) {
    return res.status(401).json({
      error: "يجب تسجيل الدخول أولاً"
    });
  }

  pool.query(
    `SELECT id, username, is_guest, is_banned,
            level, coins, avatar, character
     FROM players
     WHERE id = $1`,
    [req.session.playerId]
  ).then(result => {
    const player = result.rows[0];

    if (!player) {
      return req.session.destroy(() => {
        res.status(401).json({
          error: "الحساب غير موجود"
        });
      });
    }

    if (player.is_banned) {
      return req.session.destroy(() => {
        res.status(403).json({
          error: "هذا الحساب موقوف"
        });
      });
    }

    req.player = player;
    next();
  }).catch(error => {
    console.error("Player authentication error:", error);
    res.status(500).json({
      error: "تعذر التحقق من الحساب"
    });
  });
}

function requireAdmin(req, res, next) {
  if (!req.session.isAdmin) {
    return res.status(401).json({
      error: "غير مصرح بالدخول"
    });
  }

  next();
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));

  return x.length === y.length &&
    crypto.timingSafeEqual(x, y);
}

function regeneratePlayerSession(req, playerId) {
  return new Promise((resolve, reject) => {
    req.session.regenerate(error => {
      if (error) return reject(error);

      req.session.playerId = playerId;
      req.session.isAdmin = false;

      req.session.save(saveError => {
        if (saveError) return reject(saveError);
        resolve();
      });
    });
  });
}

function regenerateAdminSession(req, username) {
  return new Promise((resolve, reject) => {
    req.session.regenerate(error => {
      if (error) return reject(error);

      req.session.isAdmin = true;
      req.session.adminUsername = username;

      req.session.save(saveError => {
        if (saveError) return reject(saveError);
        resolve();
      });
    });
  });
}

function publicPlayer(player) {
  return {
    id: player.id,
    username: player.username,
    level: player.level,
    coins: player.coins,
    avatar: player.avatar,
    is_guest: player.is_guest,
    character: player.character
  };
}

function validUsername(username) {
  return /^[a-zA-Z0-9_]{3,20}$/.test(username);
}

function validPassword(password) {
  return password.length >= 8 && password.length <= 100;
}

// فحص حجم وعمق بيانات الشخصية دون فرض شكل واحد عليها
function validCharacter(value, depth = 0) {
  if (depth > 8) return false;

  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean"
  ) {
    return true;
  }

  if (typeof value === "number") {
    return Number.isFinite(value);
  }

  if (Array.isArray(value)) {
    return value.length <= 100 &&
      value.every(item => validCharacter(item, depth + 1));
  }

  if (typeof value === "object") {
    const keys = Object.keys(value);

    if (keys.length > 100) return false;

    for (const key of keys) {
      if (
        ["__proto__", "prototype", "constructor"].includes(key) ||
        !validCharacter(value[key], depth + 1)
      ) {
        return false;
      }
    }

    return true;
  }

  return false;
}

// ==========================================
// DATABASE INITIALIZATION
// ==========================================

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

  // ترقيات آمنة: لا تحذف أو تعيد إنشاء بيانات اللاعبين.
  await pool.query(`
    ALTER TABLE players
    ADD COLUMN IF NOT EXISTS is_guest
    BOOLEAN NOT NULL DEFAULT FALSE;

    ALTER TABLE players
    ADD COLUMN IF NOT EXISTS character JSONB DEFAULT NULL;
  `);

  await pool.query(`
    INSERT INTO game_settings
      (setting_key, setting_value)
    VALUES
      ('music', '{"enabled":true,"volume":50,"track":""}')
    ON CONFLICT (setting_key) DO NOTHING
  `);

  console.log("MI ZONE database ready");
}

// ==========================================
// GUEST LOGIN
// ==========================================

app.post("/api/auth/guest", guestLimiter, async (req, res) => {
  try {
    const username =
      "guest_" + crypto.randomBytes(8).toString("hex");

    const password =
      crypto.randomBytes(32).toString("hex");

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO players
        (username, password_hash, is_guest)
       VALUES ($1, $2, TRUE)
       RETURNING id, username, level, coins, avatar,
                 is_guest, character`,
      [username, hash]
    );

    const player = result.rows[0];

    await regeneratePlayerSession(req, player.id);

    res.status(201).json({
      success: true,
      is_guest: true,
      player: publicPlayer(player)
    });
  } catch (error) {
    console.error("Guest login error:", error);
    res.status(500).json({
      error: "تعذر الدخول كضيف"
    });
  }
});

// ==========================================
// CLAIM GUEST ACCOUNT
// ==========================================

app.post(
  "/api/auth/claim-guest",
  requirePlayer,
  loginLimiter,
  async (req, res) => {
    try {
      if (!req.player.is_guest) {
        return res.status(409).json({
          error: "هذا الحساب ليس حساب ضيف"
        });
      }

      const username = String(req.body.username || "").trim();
      const password = String(req.body.password || "");

      if (!validUsername(username)) {
        return res.status(400).json({
          error: "اسم المستخدم يجب أن يكون من 3 إلى 20 حرفاً أو رقماً"
        });
      }

      if (!validPassword(password)) {
        return res.status(400).json({
          error: "كلمة المرور يجب أن تكون 8 أحرف على الأقل"
        });
      }

      const hash = await bcrypt.hash(password, 12);

      const result = await pool.query(
        `UPDATE players
         SET username = $1,
             password_hash = $2,
             is_guest = FALSE
         WHERE id = $3
           AND is_guest = TRUE
           AND is_banned = FALSE
         RETURNING id, username, level, coins, avatar,
                   is_guest, character`,
        [username, hash, req.session.playerId]
      );

      if (!result.rows[0]) {
        return res.status(409).json({
          error: "تعذر تحويل حساب الضيف"
        });
      }

      res.json({
        success: true,
        player: publicPlayer(result.rows[0])
      });
    } catch (error) {
      if (error.code === "23505") {
        return res.status(409).json({
          error: "اسم المستخدم مستخدم بالفعل"
        });
      }

      console.error("Guest conversion error:", error);
      res.status(500).json({
        error: "تعذر تحويل حساب الضيف"
      });
    }
  }
);

// ==========================================
// REGISTER
// ==========================================

app.post("/api/auth/register", loginLimiter, async (req, res) => {
  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");

    if (!validUsername(username)) {
      return res.status(400).json({
        error: "اسم المستخدم يجب أن يكون من 3 إلى 20 حرفاً أو رقماً"
      });
    }

    if (!validPassword(password)) {
      return res.status(400).json({
        error: "كلمة المرور يجب أن تكون 8 أحرف على الأقل"
      });
    }

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `INSERT INTO players
        (username, password_hash, is_guest)
       VALUES ($1, $2, FALSE)
       RETURNING id, username, level, coins, avatar,
                 is_guest, character`,
      [username, hash]
    );

    const player = result.rows[0];

    await regeneratePlayerSession(req, player.id);

    res.status(201).json({
      success: true,
      player: publicPlayer(player)
    });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "اسم المستخدم مستخدم بالفعل"
      });
    }

    console.error("Register error:", error);
    res.status(500).json({
      error: "حدث خطأ في إنشاء الحساب"
    });
  }
});

// ==========================================
// LOGIN
// ==========================================

app.post("/api/auth/login", loginLimiter, async (req, res) => {
  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");

    const result = await pool.query(
      "SELECT * FROM players WHERE username = $1",
      [username]
    );

    const player = result.rows[0];

    if (
      !player ||
      !(await bcrypt.compare(password, player.password_hash))
    ) {
      return res.status(401).json({
        error: "اسم المستخدم أو كلمة المرور غير صحيحة"
      });
    }

    if (player.is_banned) {
      return res.status(403).json({
        error: "هذا الحساب موقوف"
      });
    }

    await regeneratePlayerSession(req, player.id);

    res.json({
      success: true,
      player: publicPlayer(player)
    });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({
      error: "تعذر تسجيل الدخول"
    });
  }
});

// ==========================================
// CURRENT PLAYER
// ==========================================

app.get("/api/auth/me", requirePlayer, (req, res) => {
  res.json({
    player: publicPlayer(req.player)
  });
});

// ==========================================
// SAVE CHARACTER
// ==========================================

app.put(
  "/api/player/character",
  requirePlayer,
  async (req, res) => {
    try {
      const character = req.body.character;

      if (
        !character ||
        typeof character !== "object" ||
        Array.isArray(character) ||
        !validCharacter(character)
      ) {
        return res.status(400).json({
          error: "بيانات الشخصية غير صحيحة"
        });
      }

      const characterData = JSON.stringify(character);

      if (Buffer.byteLength(characterData, "utf8") > 10000) {
        return res.status(400).json({
          error: "بيانات الشخصية كبيرة جداً"
        });
      }

      const result = await pool.query(
        `UPDATE players
         SET character = $1::jsonb
         WHERE id = $2
         RETURNING id, username, character`,
        [characterData, req.session.playerId]
      );

      if (!result.rows[0]) {
        return res.status(404).json({
          error: "الحساب غير موجود"
        });
      }

      res.json({
        success: true,
        player: result.rows[0]
      });
    } catch (error) {
      console.error("Character save error:", error);
      res.status(500).json({
        error: "تعذر حفظ الشخصية"
      });
    }
  }
);

// ==========================================
// LOGOUT
// ==========================================

app.post("/api/auth/logout", (req, res) => {
  req.session.destroy(error => {
    if (error) {
      return res.status(500).json({
        error: "تعذر تسجيل الخروج"
      });
    }

    res.clearCookie("mi_zone.sid", {
      httpOnly: true,
      sameSite: "lax",
      secure: "auto"
    });

    res.json({ success: true });
  });
});

// ==========================================
// ADMIN LOGIN
// ==========================================

app.post(
  "/api/admin/login",
  adminLimiter,
  async (req, res) => {
    try {
      const username = String(req.body.username || "");
      const password = String(req.body.password || "");

      const validUser =
        safeEqual(username, process.env.ADMIN_USERNAME);

      const validPassword =
        safeEqual(password, process.env.ADMIN_PASSWORD);

      if (!validUser || !validPassword) {
        return res.status(401).json({
          error: "بيانات الدخول غير صحيحة"
        });
      }

      await regenerateAdminSession(req, username);

      res.json({
        success: true,
        username
      });
    } catch (error) {
      console.error("Admin login error:", error);
      res.status(500).json({
        error: "تعذر إنشاء جلسة الدخول"
      });
    }
  }
);

// ==========================================
// ADMIN SESSION
// ==========================================

app.get("/api/admin/me", requireAdmin, (req, res) => {
  res.json({
    authenticated: true,
    username: req.session.adminUsername
  });
});

app.post("/api/admin/logout", requireAdmin, (req, res) => {
  req.session.destroy(error => {
    if (error) {
      return res.status(500).json({
        error: "تعذر تسجيل الخروج"
      });
    }

    res.clearCookie("mi_zone.sid", {
      httpOnly: true,
      sameSite: "lax",
      secure: "auto"
    });

    res.json({ success: true });
  });
});

// ==========================================
// ADMIN PLAYERS
// ==========================================

app.get("/api/admin/players", requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT id, username, level, coins, avatar,
             is_guest, character, is_banned, created_at
      FROM players
      ORDER BY id DESC
      LIMIT 500
    `);

    res.json({ players: result.rows });
  } catch (error) {
    console.error("Admin players error:", error);
    res.status(500).json({
      error: "تعذر تحميل اللاعبين"
    });
  }
});

// ==========================================
// ADMIN EDIT PLAYER
// ==========================================

app.patch(
  "/api/admin/players/:id",
  requireAdmin,
  async (req, res) => {
    try {
      const id = Number(req.params.id);
      const { level, coins, is_banned } = req.body;

      if (!Number.isInteger(id) || id < 1) {
        return res.status(400).json({
          error: "رقم لاعب غير صحيح"
        });
      }

      if (
        level !== undefined &&
        (!Number.isInteger(Number(level)) || Number(level) < 1)
      ) {
        return res.status(400).json({
          error: "المستوى غير صحيح"
        });
      }

      if (
        coins !== undefined &&
        (!Number.isInteger(Number(coins)) || Number(coins) < 0)
      ) {
        return res.status(400).json({
          error: "عدد العملات غير صحيح"
        });
      }

      if (
        is_banned !== undefined &&
        typeof is_banned !== "boolean"
      ) {
        return res.status(400).json({
          error: "حالة الحظر غير صحيحة"
        });
      }

      const result = await pool.query(
        `UPDATE players
         SET level = COALESCE($1, level),
             coins = COALESCE($2, coins),
             is_banned = COALESCE($3, is_banned)
         WHERE id = $4
         RETURNING id, username, level, coins, is_banned`,
        [
          level === undefined ? null : Number(level),
          coins === undefined ? null : Number(coins),
          is_banned === undefined ? null : is_banned,
          id
        ]
      );

      if (!result.rows[0]) {
        return res.status(404).json({
          error: "اللاعب غير موجود"
        });
      }

      res.json({ player: result.rows[0] });
    } catch (error) {
      console.error("Admin edit player error:", error);
      res.status(500).json({
        error: "تعذر تعديل اللاعب"
      });
    }
  }
);

// ==========================================
// ADMIN MUSIC
// ==========================================

app.get("/api/admin/music", requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT setting_value
       FROM game_settings
       WHERE setting_key = 'music'`
    );

    res.json({
      music: result.rows[0]?.setting_value || {}
    });
  } catch (error) {
    console.error("Music load error:", error);
    res.status(500).json({
      error: "تعذر تحميل إعدادات الموسيقى"
    });
  }
});

app.put("/api/admin/music", requireAdmin, async (req, res) => {
  try {
    const enabled = req.body.enabled;

    if (typeof enabled !== "boolean") {
      return res.status(400).json({
        error: "حالة الموسيقى غير صحيحة"
      });
    }

    const rawVolume = Number(req.body.volume ?? 50);

    if (!Number.isFinite(rawVolume)) {
      return res.status(400).json({
        error: "مستوى الصوت غير صحيح"
      });
    }

    const volume = Math.max(0, Math.min(100, rawVolume));
    const track = String(req.body.track || "").slice(0, 500);

    const music = { enabled, volume, track };

    await pool.query(
      `INSERT INTO game_settings
        (setting_key, setting_value, updated_at)
       VALUES ('music', $1, NOW())
       ON CONFLICT (setting_key)
       DO UPDATE SET setting_value = $1, updated_at = NOW()`,
      [JSON.stringify(music)]
    );

    res.json({ success: true, music });
  } catch (error) {
    console.error("Music save error:", error);
    res.status(500).json({
      error: "تعذر حفظ إعدادات الموسيقى"
    });
  }
});

// ==========================================
// ADMIN EVENTS
// ==========================================

app.get("/api/admin/events", requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM game_events
       ORDER BY created_at DESC
       LIMIT 200`
    );

    res.json({ events: result.rows });
  } catch (error) {
    console.error("Events load error:", error);
    res.status(500).json({
      error: "تعذر تحميل الفعاليات"
    });
  }
});

app.post("/api/admin/events", requireAdmin, async (req, res) => {
  try {
    const title = String(req.body.title || "").trim().slice(0, 120);
    const description = String(req.body.description || "").slice(0, 3000);
    const reward = Number(req.body.reward ?? 0);
    const startsAt = req.body.starts_at || null;
    const endsAt = req.body.ends_at || null;

    if (!title) {
      return res.status(400).json({
        error: "اكتب اسم الفعالية"
      });
    }

    if (!Number.isSafeInteger(reward) || reward < 0) {
      return res.status(400).json({
        error: "المكافأة غير صحيحة"
      });
    }

    const result = await pool.query(
      `INSERT INTO game_events
        (title, description, reward, starts_at, ends_at, active)
       VALUES ($1, $2, $3, $4, $5, FALSE)
       RETURNING *`,
      [title, description, reward, startsAt, endsAt]
    );

    res.status(201).json({ event: result.rows[0] });
  } catch (error) {
    console.error("Event create error:", error);
    res.status(500).json({
      error: "تعذر إنشاء الفعالية"
    });
  }
});

app.patch(
  "/api/admin/events/:id",
  requireAdmin,
  async (req, res) => {
    try {
      const id = Number(req.params.id);

      if (
        !Number.isInteger(id) ||
        id < 1 ||
        typeof req.body.active !== "boolean"
      ) {
        return res.status(400).json({
          error: "بيانات الفعالية غير صحيحة"
        });
      }

      const result = await pool.query(
        `UPDATE game_events
         SET active = $1
         WHERE id = $2
         RETURNING *`,
        [req.body.active, id]
      );

      if (!result.rows[0]) {
        return res.status(404).json({
          error: "الفعالية غير موجودة"
        });
      }

      res.json({ event: result.rows[0] });
    } catch (error) {
      console.error("Event update error:", error);
      res.status(500).json({
        error: "تعذر تعديل الفعالية"
      });
    }
  }
);

app.delete(
  "/api/admin/events/:id",
  requireAdmin,
  async (req, res) => {
    try {
      const id = Number(req.params.id);

      if (!Number.isInteger(id) || id < 1) {
        return res.status(400).json({
          error: "رقم الفعالية غير صحيح"
        });
      }

      const result = await pool.query(
        `DELETE FROM game_events
         WHERE id = $1
         RETURNING id`,
        [id]
      );

      if (!result.rows[0]) {
        return res.status(404).json({
          error: "الفعالية غير موجودة"
        });
      }

      res.json({ success: true });
    } catch (error) {
      console.error("Event delete error:", error);
      res.status(500).json({
        error: "تعذر حذف الفعالية"
      });
    }
  }
);

// ==========================================
// HEALTH CHECK
// ==========================================

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      status: "ok",
      game: "MI ZONE",
      database: "connected"
    });
  } catch (error) {
    res.status(503).json({
      status: "error",
      game: "MI ZONE",
      database: "disconnected"
    });
  }
});

// ==========================================
// AUTHENTICATED MULTIPLAYER
// ==========================================

const rooms = new Map();
const MAX_PLAYERS = 20;

io.use(async (socket, next) => {
  try {
    const playerId = socket.request.session?.playerId;

    if (!playerId) {
      return next(new Error("يجب تسجيل الدخول أولاً"));
    }

    const result = await pool.query(
      `SELECT id, username, is_banned
       FROM players
       WHERE id = $1`,
      [playerId]
    );

    const player = result.rows[0];

    if (!player || player.is_banned) {
      return next(new Error("الحساب غير متاح"));
    }

    socket.data.player = {
      id: player.id,
      username: player.username
    };

    next();
  } catch (error) {
    console.error("Socket authentication error:", error);
    next(new Error("تعذر التحقق من الحساب"));
  }
});

io.on("connection", socket => {

  socket.on("joinGame", () => {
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

    // الاسم يأتي من قاعدة البيانات وليس من جهاز اللاعب.
    const player = {
      id: socket.id,
      playerId: socket.data.player.id,
      name: socket.data.player.username,
      x: 0,
      y: 0,
      z: 0,
      rotation: 0
    };

    players.set(socket.id, player);

    socket.data.room = roomName;
    socket.data.lastMove = 0;

    socket.join(roomName);

    socket.emit("joinedGame", {
      id: socket.id,
      players: Array.from(players.values()).filter(
        p => p.id !== socket.id
      )
    });

    socket.to(roomName).emit("playerJoined", player);
  });

  socket.on("playerMove", position => {
    const roomName = socket.data.room;

    if (!roomName || !position || typeof position !== "object") {
      return;
    }

    const now = Date.now();

    // الحد من الرسائل المتكررة بسرعة كبيرة.
    if (now - (socket.data.lastMove || 0) < 50) {
      return;
    }

    socket.data.lastMove = now;

    const players = rooms.get(roomName);
    const player = players?.get(socket.id);

    if (!player) return;

    const x = Number(position.x);
    const z = Number(position.z);
    const rotation = Number(position.rotation);

    if (![x, z, rotation].every(Number.isFinite)) {
      return;
    }

    if (
      Math.abs(x) > 10000 ||
      Math.abs(z) > 10000 ||
      Math.abs(rotation) > 100000
    ) {
      return;
    }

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

    if (players.size === 0) {
      rooms.delete(roomName);
    }
  });
});

// ==========================================
// START SERVER
// ==========================================

async function startServer() {
  try {
    await initializeDatabase();

    const PORT = process.env.PORT || 3000;

    server.listen(PORT, "0.0.0.0", () => {
      console.log("--------------------------------");
      console.log("MI ZONE SERVER IS RUNNING");
      console.log("PORT:", PORT);
      console.log("DATABASE: CONNECTED");
      console.log("MULTIPLAYER: SESSION PROTECTED");
      console.log("--------------------------------");
    });
  } catch (error) {
    console.error("MI ZONE STARTUP FAILED:", error);
    process.exit(1);
  }
}

startServer();
