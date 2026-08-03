// =======================
// WiFi IDS – Professional Server
// =======================
const express = require("express");
const app = express();
const http = require("http");
const server = http.createServer(app);
const cors = require("cors");
const io = require("socket.io")(server, {
    cors: { origin: "*" }
});

app.use(cors());
app.use(express.json());
app.use(express.static("public"));

// Stats storage
let alerts = [];
let liveStats = {
    packets: 0,
    deauth: 0,
    beacon: 0,
    probe: 0,
    target_beacon: 0,
    devices: 0,
    rssi: 0,
    lastUpdate: Date.now()
};
let serverStatus = "Connected";
let isArmed = true;
let networkInfo = {
    ssid: "",
    devices: [],
    activity: []
};

// =======================
// API: System Control
// =======================
app.get("/api/system/status", (req, res) => {
    res.json({
        armed: isArmed,
        server: serverStatus,
        network: networkInfo.ssid,
        uptime: process.uptime(),
        alertsCount: alerts.length,
        liveStats: liveStats
    });
});

app.post("/api/system/arm", (req, res) => {
    isArmed = req.body.armed !== undefined ? req.body.armed : !isArmed;
    io.emit("system:arm", isArmed);
    res.json({ armed: isArmed, message: `System ${isArmed ? 'armed' : 'disarmed'}` });
});

app.post("/api/alerts/clear", (req, res) => {
    alerts = [];
    io.emit("alerts:cleared");
    res.json({ cleared: true, count: 0 });
});

// =======================
// API: ESP32 → Server Alert
// =======================
app.post("/api/alert", (req, res) => {
    const data = req.body;

    // Validate
    if (!data || !data.attack) {
        return res.status(400).json({ error: "Invalid payload" });
    }

    // Update live stats
    liveStats = {
        packets: data.packets || 0,
        deauth: data.deauth || 0,
        beacon: data.beacon || 0,
        probe: data.probe || 0,
        target_beacon: data.target_beacon || 0,
        devices: data.devices || 0,
        rssi: data.rssi || 0,
        lastUpdate: Date.now()
    };

    // Update network info
    if (data.network) {
        networkInfo.ssid = data.network;
    }

    // Emit live stats
    io.emit("stats:update", liveStats);
    io.emit("network:update", networkInfo);

    // Ignore normal traffic if system is armed
    if (data.attack === "NORMAL") {
        if (!isArmed) {
            return res.json({ status: "monitoring", attack: "NORMAL" });
        }
        // Still send normal updates for monitoring
        io.emit("traffic:normal", data);
        return res.json({ status: "monitoring", attack: "NORMAL" });
    }

    // If disarmed, ignore attacks
    if (!isArmed) {
        return res.json({ status: "ignored", reason: "system_disarmed" });
    }

    // Store attack
    data.timestamp = Date.now();
    data.id = Date.now() + "_" + Math.random().toString(36).substr(2, 9);
    
    alerts.unshift(data); // Add to beginning
    
    // Keep only last 1000 alerts
    if (alerts.length > 1000) {
        alerts.pop();
    }

    console.log(`🚨 [ATTACK] ${data.attack} | Network: ${data.network || 'Unknown'} | PPS: ${data.packets}`);

    // Send to dashboard
    io.emit("alert:new", data);
    io.emit("alerts:count", alerts.length);

    return res.json({ 
        status: "alert_saved", 
        attack: data.attack,
        id: data.id 
    });
});

// =======================
// API: Get Alerts
// =======================
app.get("/api/alerts", (req, res) => {
    const limit = parseInt(req.query.limit) || 100;
    const filtered = alerts.slice(0, limit);
    res.json({
        total: alerts.length,
        limit: limit,
        alerts: filtered
    });
});

app.get("/api/alerts/stats", (req, res) => {
    const stats = {
        total: alerts.length,
        byType: {},
        recent: alerts.slice(0, 10)
    };

    alerts.forEach(alert => {
        stats.byType[alert.attack] = (stats.byType[alert.attack] || 0) + 1;
    });

    res.json(stats);
});

// =======================
// Start Server
// =======================
const PORT = 3000;
server.listen(PORT, () => {
    console.log(`🚀 Server running on port ${PORT}`);
    console.log(`📊 Dashboard: http://localhost:${PORT}`);
});

// =======================
// WebSocket Events
// =======================
io.on("connection", (socket) => {
    console.log("📱 Dashboard connected");

    // Send initial data
    socket.emit("system:init", {
        armed: isArmed,
        status: serverStatus,
        network: networkInfo,
        stats: liveStats,
        alertsCount: alerts.length
    });

    // Send recent alerts
    if (alerts.length > 0) {
        socket.emit("alerts:recent", alerts.slice(0, 20));
    }

    socket.on("disconnect", () => {
        console.log("📱 Dashboard disconnected");
    });
});

// Heartbeat
setInterval(() => {
    io.emit("heartbeat", {
        timestamp: Date.now(),
        connectedClients: io.engine.clientsCount
    });
}, 30000);