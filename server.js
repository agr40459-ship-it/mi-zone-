const express = require("express");
const http = require("http");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);

const io = new Server(server, {
  cors: {
    origin: "*",
    methods: ["GET", "POST"]
  }
});

app.use(express.static("public"));

const rooms = new Map();
const MAX_PLAYERS = 20;

io.on("connection", (socket) => {
  console.log("Player connected:", socket.id);

  socket.on("joinGame", (playerName) => {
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
      players: Array.from(players.values())
        .filter(p => p.id !== socket.id)
    });

    socket.to(roomName).emit("playerJoined", player);

    console.log("Players in room:", players.size);
  });

  socket.on("playerMove", (position) => {
    const roomName = socket.data.room;
    if (!roomName) return;

    const players = rooms.get(roomName);
    if (!players) return;

    const player = players.get(socket.id);
    if (!player || !position) return;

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
      x: player.x,
      z: player.z,
      rotation: player.rotation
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

    console.log("Player disconnected:", socket.id);
  });
});

app.get("/", (req, res) => {
  res.sendFile(__dirname + "/public/index.html");
});

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

const PORT = process.env.PORT || 3000;

server.listen(PORT, "0.0.0.0", () => {
  console.log("MI ZONE server running on port " + PORT);
});
