# ESP32 Wi-Fi Intrusion Detection System (Wi-Fi IDS)

An ESP32-based Wi-Fi Intrusion Detection System (IDS) that passively monitors wireless networks for suspicious activities such as deauthentication attacks, Evil Twin access points, beacon flooding, and probe request flooding. The system provides real-time alerts through a web dashboard and email notifications, helping administrators identify potential wireless security threats.

---

## Features

- 📡 Passive Wi-Fi packet monitoring using ESP32
- 🚨 Detects Deauthentication attacks
- 🎭 Detects Evil Twin (Rogue Access Point) attacks
- 📶 Detects Beacon Flood attacks
- 🔍 Detects Probe Request Flood attacks
- 📊 Real-time web dashboard
- 📈 Live attack statistics and monitoring
- 🔔 Email alert notifications
- 📝 Attack logging with timestamps
- 🌐 REST API for communication between ESP32 and backend
- ⚡ Lightweight and low-cost implementation

---

## Architecture

```text
                   Wi-Fi Network
                        │
                        ▼
              ESP32 (Monitor Mode)
                        │
              Packet Analysis Engine
                        │
          Attack Detection Algorithms
                        │
            HTTP / REST Communication
                        │
                        ▼
              Node.js Backend Server
                        │
         ┌──────────────┴──────────────┐
         ▼                             ▼
   Web Dashboard                Email Alerts
         │
         ▼
   Live Monitoring & Logs
```

---

## Attack Detection

### Deauthentication Attack
Detects excessive Wi-Fi deauthentication frames which are commonly used to disconnect devices from the network.

### Evil Twin Detection
Identifies multiple access points broadcasting the same SSID but different BSSID (MAC addresses), indicating a possible rogue access point.

### Beacon Flood Detection
Detects an abnormal number of beacon frames generated within a short period, which may indicate a beacon flooding attack.

### Probe Request Flood Detection
Monitors excessive probe request frames that could indicate reconnaissance or denial-of-service attempts.

---

## Technology Stack

### Hardware

- ESP32 Development Board
- Wi-Fi Antenna (Built-in)
- Optional 16x2 I2C LCD
- Optional Buzzer

### Software

- Arduino IDE
- ESP32 Arduino Framework
- Node.js
- Express.js
- HTML
- CSS
- JavaScript
- Socket.IO
- SMTP Email Service

---

## Project Structure

```text
ESP32-WiFi-IDS/
│
├── esp.ino              # ESP32 IDS firmware
├── server.ino           # ESP32 web server / communication module
├── index.js             # Node.js backend server
├── index.html           # Web dashboard
├── alerts.json          # Attack log storage
├── package.json         # Node.js dependencies
├── package-lock.json
└── README.md
```
## Dashboard Features

- Live attack detection
- Real-time attack counter
- Attack history
- Timestamp logging
- Device information
- RSSI monitoring
- Channel monitoring
- Attack severity
- Sensor connection status

---

## Installation

### Clone Repository

```bash
git clone https://github.com/yourusername/wifi-ids.git

cd wifi-ids
```

---

### ESP32 Setup

1. Install Arduino IDE.
2. Install ESP32 Board Package.
3. Install required libraries.
4. Configure Wi-Fi credentials.
5. Upload firmware to ESP32.

---

### Backend

Install dependencies

```bash
npm install
```

Start server

```bash
npm start
```

---

## API Communication

ESP32 sends detected attacks to the backend using HTTP POST requests.

Example payload:

```json
{
  "timestamp": "2026-08-03T14:32:15",
  "attack_type": "Deauthentication",
  "mac_address": "AA:BB:CC:DD:EE:FF",
  "rssi": -42,
  "channel": 6,
  "severity": "High"
}
```

---

## Detection Workflow

```text
Capture Wi-Fi Packets
          │
          ▼
Frame Analysis
          │
          ▼
Attack Classification
          │
          ▼
Generate Alert
          │
          ▼
Store Log
          │
          ▼
Display on Dashboard
          │
          ▼
Send Email Notification
```

---



## Applications

- Home Wi-Fi Security
- Enterprise Wireless Monitoring
- Educational Labs
- Smart Offices
- IoT Network Security
- Wireless Security Research

---

## Security Notice

This project is intended for defensive cybersecurity purposes only. Use it only on networks you own or have explicit permission to monitor. Unauthorized monitoring or testing of third-party networks may violate laws and regulations.

---

## Contributing

Contributions are welcome. Feel free to open an issue or submit a pull request for improvements and new features.

---

## License

This project is licensed under the MIT License.

---

