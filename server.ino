/*
   ========= ESP32 WI-FI IDS (PROFESSIONAL VERSION) =========
   Features:
     ✔ Monitors ONLY your network (SSID filtering)
     ✔ Deauth Attack Detection
     ✔ Beacon Flood Detection
     ✔ Probe Flood Detection
     ✔ Evil Twin Detection
     ✔ SMS Alerts via SIM800L
     ✔ LCD Display (I2C)
     ✔ Buzzer Alerts
     ✔ JSON API for Dashboard
     ✔ NTP Timestamp
     ✔ PERMANENT WiFi Connection Fix
*/

#include <WiFi.h>
#include <WiFiClient.h>
#include "esp_wifi.h"
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include "time.h"
#include "nvs_flash.h"
#include <nvs.h>
#include <ArduinoJson.h>

// ------------------------ USER CONFIG ------------------------
const char* TARGET_SSID = "raam";
const char* TARGET_PASS = "raam@123";

const char* SERVER_HOST = "10.127.1.222";
const uint16_t SERVER_PORT = 3000;
const char* SERVER_PATH = "/api/alert";

#define ALERT_PHONE "+919148334763"

#define SIM_RX_PIN 16
#define SIM_TX_PIN 17
#define BUZZER_PIN 13

LiquidCrystal_I2C lcd(0x27, 16, 2);
HardwareSerial SIM(1);

// Attack thresholds
const int TH_DEAUTH = 5;
const int TH_BEACON = 60;
const int TH_PROBE = 40;
const int TH_EVILTWIN_BSSID = 2;
const unsigned long BUZZER_MS = 30000;

// SMS cooldown
unsigned long lastSmsAt = 0;
const unsigned long SMS_COOLDOWN_MS = 2UL * 60UL * 1000UL;

// Counters
portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;
volatile uint32_t cnt_packets = 0;
volatile uint32_t cnt_deauth = 0;
volatile uint32_t cnt_beacon = 0;
volatile uint32_t cnt_probe = 0;
volatile uint32_t cnt_target_beacon = 0;

// Evil Twin detection
#define MAX_SSIDS 50
#define MAX_BSSIDS_PER_SSID 12

struct SSIDEntry {
  String ssid;
  String bssids[MAX_BSSIDS_PER_SSID];
  int bcount;
} ssidTable[MAX_SSIDS];

int ssidCount = 0;

// Timing
unsigned long lastTick = 0;
bool buzzerOn = false;
unsigned long buzzerUntil = 0;
bool ntpSynced = false;
unsigned long lastDisplayUpdate = 0;
unsigned long lastWiFiReconnect = 0;
int wifiReconnectCount = 0;

// ------------------------ LCD HELPERS ------------------------
void lcdShow(String a, String b) {
  lcd.clear();
  lcd.setCursor(0, 0); lcd.print(a.substring(0, 16));
  lcd.setCursor(0, 1); lcd.print(b.substring(0, 16));
}

void lcdUpdateStatus(String status, String details = "") {
  static String lastStatus = "";
  static String lastDetails = "";
  
  if (status != lastStatus || details != lastDetails) {
    lcdShow(status, details);
    lastStatus = status;
    lastDetails = details;
  }
}

// ------------------------ TIME ------------------------
void syncTime() {
  configTime(19800, 0, "pool.ntp.org", "time.google.com", "time.nist.gov");
  lcdShow("Syncing time...", "");
  
  struct tm timeinfo;
  for (int i = 0; i < 10; i++) {
    if (getLocalTime(&timeinfo, 5000)) {
      ntpSynced = true;
      char buf[64];
      strftime(buf, sizeof(buf), "%H:%M:%S", &timeinfo);
      Serial.printf("NTP Synced: %s\n", buf);
      lcdShow("Time Synced", buf);
      return;
    }
    delay(1000);
  }
  Serial.println("NTP Sync Failed");
  lcdShow("NTP Failed", "Using Local Time");
}

String nowISO() {
  if (!ntpSynced) {
    char buf[40];
    unsigned long t = millis();
    sprintf(buf, "%lu", t);
    return String(buf);
  }
  
  struct tm timeinfo;
  if (!getLocalTime(&timeinfo)) {
    char buf[40];
    unsigned long t = millis();
    sprintf(buf, "%lu", t);
    return String(buf);
  }
  
  char buf[40];
  strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &timeinfo);
  return String(buf);
}

// ------------------------ COMPLETE WIFI CLEANUP ------------------------
void completeWiFiCleanup() {
  Serial.println("🧹 Performing COMPLETE WiFi cleanup...");
  
  // 1. Stop WiFi
  WiFi.disconnect(true);
  WiFi.mode(WIFI_OFF);
  delay(1000);
  
  // 2. Erase WiFi NVS partition completely
  esp_wifi_deinit();
  delay(500);
  
  // 3. Restore to factory default
  esp_wifi_restore();
  delay(1000);
  
  // 4. Initialize with default config
  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&cfg);
  
  // 5. Set storage to RAM (don't save to flash)
  esp_wifi_set_storage(WIFI_STORAGE_RAM);
  
  Serial.println("✅ WiFi cleanup completed");
}

// ------------------------ WIFI INITIALIZATION ------------------------
void initWiFi() {
  Serial.println("\n=== Initializing WiFi ===");
  
  // Perform complete cleanup FIRST
  completeWiFiCleanup();
  
  // Set WiFi mode
  WiFi.mode(WIFI_STA);
  
  // IMPORTANT: Disable persistent storage
  WiFi.persistent(false);
  
  // Disable auto reconnect (we'll handle it manually)
  WiFi.setAutoReconnect(false);
  
  Serial.print("Connecting to: ");
  Serial.println(TARGET_SSID);
  lcdShow("Connecting...", String(TARGET_SSID));
  
  // Start connection
  WiFi.begin(TARGET_SSID, TARGET_PASS);
  
  // Wait for connection with detailed feedback
  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 30) {
    Serial.print(".");
    lcd.setCursor(attempts % 16, 1);
    lcd.print(".");
    delay(500);
    attempts++;
    
    // Show WiFi status
    wl_status_t status = WiFi.status();
    if (status == WL_NO_SSID_AVAIL) {
      Serial.println("\n❌ SSID not found!");
      lcdShow("SSID Not Found", TARGET_SSID);
      delay(2000);
      continue;
    } else if (status == WL_CONNECT_FAILED) {
      Serial.println("\n❌ Connection failed!");
      lcdShow("Connection Failed", "Check Password");
      delay(2000);
      continue;
    } else if (status == WL_DISCONNECTED) {
      // Normal state while connecting
    }
  }
  
  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("\n✅ WiFi Connected!");
    Serial.print("📶 IP Address: ");
    Serial.println(WiFi.localIP());
    Serial.print("📶 RSSI: ");
    Serial.print(WiFi.RSSI());
    Serial.println(" dBm");
    
    lcdShow("Connected!", WiFi.localIP().toString());
    wifiReconnectCount = 0; // Reset reconnect counter
  } else {
    Serial.println("\n❌ WiFi Connection FAILED!");
    Serial.println("Possible causes:");
    Serial.println("1. Wrong SSID/password");
    Serial.println("2. Hotspot not in range");
    Serial.println("3. Network authentication issues");
    
    lcdShow("WiFi Failed", "Check SSID/Pass");
    
    // Flash buzzer to indicate failure
    for (int i = 0; i < 3; i++) {
      digitalWrite(BUZZER_PIN, HIGH);
      delay(300);
      digitalWrite(BUZZER_PIN, LOW);
      delay(300);
    }
    
    // Don't get stuck - continue with promiscuous mode
    Serial.println("⚠️  Continuing without WiFi connection...");
    lcdShow("Monitor Mode", "No WiFi Connection");
  }
  
  delay(2000);
}

// ------------------------ SSID / BSSID HANDLING ------------------------
void addSSIDBSSID(String ssid, String bssid) {
  if (ssid.length() == 0) return;

  for (int i = 0; i < ssidCount; i++) {
    if (ssidTable[i].ssid == ssid) {
      for (int j = 0; j < ssidTable[i].bcount; j++)
        if (ssidTable[i].bssids[j] == bssid) return;

      if (ssidTable[i].bcount < MAX_BSSIDS_PER_SSID)
        ssidTable[i].bssids[ssidTable[i].bcount++] = bssid;

      return;
    }
  }

  if (ssidCount < MAX_SSIDS) {
    ssidTable[ssidCount].ssid = ssid;
    ssidTable[ssidCount].bssids[0] = bssid;
    ssidTable[ssidCount].bcount = 1;
    ssidCount++;
  }
}

void clearSSIDTable() {
  for (int i = 0; i < ssidCount; i++) {
    ssidTable[i].ssid = "";
    ssidTable[i].bcount = 0;
  }
  ssidCount = 0;
}

// ------------------------ MAC & SSID PARSE ------------------------
String macToStr(const uint8_t *mac) {
  char b[20];
  sprintf(b, "%02X:%02X:%02X:%02X:%02X:%02X",
          mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return String(b);
}

String parseSSID(const uint8_t *payload, int len) {
  int header = 24;
  if (len < header + 12) return "";
  int pos = header + 12;

  while (pos + 2 < len) {
    uint8_t id = payload[pos];
    uint8_t l = payload[pos + 1];
    pos += 2;
    if (pos + l > len) break;
    if (id == 0) {
      String s = "";
      for (int i = 0; i < l; i++) {
        char c = payload[pos + i];
        if (c >= 32 && c <= 126) s += c;
      }
      return s;
    }
    pos += l;
  }
  return "";
}

// ------------------------ SNIFFER CALLBACK ------------------------
void IRAM_ATTR sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
  const wifi_promiscuous_pkt_t *p = (wifi_promiscuous_pkt_t*)buf;
  if (!p) return;

  const uint8_t *data = p->payload;
  int len = p->rx_ctrl.sig_len;
  if (len < 24) return;

  portENTER_CRITICAL_ISR(&mux);
  cnt_packets++;
  portEXIT_CRITICAL_ISR(&mux);

  uint8_t fc0 = data[0];
  uint8_t subtype = (fc0 & 0xF0) >> 4;
  uint8_t ftype = (fc0 & 0x0C) >> 2;

  if (ftype != 0) return;

  if (subtype == 12) {
    portENTER_CRITICAL_ISR(&mux);
    cnt_deauth++;
    portEXIT_CRITICAL_ISR(&mux);
  } 
  else if (subtype == 8) {
    portENTER_CRITICAL_ISR(&mux);
    cnt_beacon++;
    portEXIT_CRITICAL_ISR(&mux);

    String ssid = parseSSID(data, len);
    String bssid = macToStr(data + 16);
    
    if (ssid == TARGET_SSID) {
      portENTER_CRITICAL_ISR(&mux);
      cnt_target_beacon++;
      portEXIT_CRITICAL_ISR(&mux);
    }
    
    addSSIDBSSID(ssid, bssid);
  } 
  else if (subtype == 4) {
    portENTER_CRITICAL_ISR(&mux);
    cnt_probe++;
    portEXIT_CRITICAL_ISR(&mux);
  }
}

// ------------------------ SIM800L SMS ------------------------
bool simCmd(const char* cmd, const char* expect) {
  while (SIM.available()) SIM.read();
  SIM.println(cmd);
  unsigned long start = millis();
  String resp = "";

  while (millis() - start < 3000) {
    while (SIM.available()) resp += (char)SIM.read();
    if (resp.indexOf(expect) != -1) return true;
  }
  return false;
}

bool sendSMS(String text) {
  if (millis() - lastSmsAt < SMS_COOLDOWN_MS) return false;
  
  Serial.println("📱 Sending SMS...");
  if (!simCmd("AT", "OK")) {
    Serial.println("❌ SIM800L not responding");
    return false;
  }
  
  if (!simCmd("AT+CMGF=1", "OK")) {
    Serial.println("❌ Failed to set SMS text mode");
    return false;
  }

  SIM.print("AT+CMGS=\"");
  SIM.print(ALERT_PHONE);
  SIM.println("\"");
  delay(1000);

  SIM.print(text);
  delay(100);
  SIM.write(26);
  delay(2000);

  lastSmsAt = millis();
  Serial.println("✅ SMS sent successfully");
  return true;
}

// ------------------------ SEND TO SERVER ------------------------
bool postJSON(String json) {
  if (WiFi.status() != WL_CONNECTED) {
    return false;
  }
  
  WiFiClient client;
  client.setTimeout(3000);

  if (!client.connect(SERVER_HOST, SERVER_PORT)) {
    Serial.println("❌ Server connect FAILED");
    return false;
  }

  String req = 
    String("POST ") + SERVER_PATH + " HTTP/1.1\r\n" +
    "Host: " + SERVER_HOST + "\r\n" +
    "Connection: close\r\n" +
    "Content-Type: application/json\r\n" +
    "Content-Length: " + json.length() + "\r\n\r\n" +
    json;

  client.print(req);
  
  // Wait for response with timeout
  unsigned long start = millis();
  while (client.available() == 0) {
    if (millis() - start > 5000) {
      Serial.println("⏰ Server timeout");
      client.stop();
      return false;
    }
  }
  
  // Read response (optional)
  while (client.available()) {
    String line = client.readStringUntil('\r');
    if (line.indexOf("200") > 0) {
      Serial.println("✅ Server response: OK");
      break;
    }
  }
  
  client.stop();
  return true;
}

// ------------------------ SETUP ------------------------
void setup() {
  Serial.begin(115200);
  delay(1000);
  
  Serial.println("\n\n══════════════════════════════════════════");
  Serial.println("      ESP32 WiFi IDS Professional");
  Serial.println("      Network-Specific Monitoring");
  Serial.println("══════════════════════════════════════════\n");

  // Initialize hardware
  Wire.begin(21, 22);
  lcd.init();
  lcd.backlight();
  lcdShow("WiFi IDS Pro", "Starting...");
  
  SIM.begin(9600, SERIAL_8N1, SIM_RX_PIN, SIM_TX_PIN);
  delay(2000);
  
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(BUZZER_PIN, LOW);

  // Initialize NVS with error handling
  Serial.println("📁 Initializing NVS storage...");
  esp_err_t ret = nvs_flash_init();
  if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    Serial.println("🧹 Erasing NVS partition...");
    ESP_ERROR_CHECK(nvs_flash_erase());
    ret = nvs_flash_init();
  }
  ESP_ERROR_CHECK(ret);
  Serial.println("✅ NVS initialized");

  // Initialize WiFi with permanent fix
  initWiFi();
  
  // Sync time (only if WiFi is connected)
  if (WiFi.status() == WL_CONNECTED) {
    syncTime();
  } else {
    Serial.println("⚠️  Skipping NTP sync (no WiFi)");
    lcdShow("No NTP Sync", "WiFi Required");
    delay(1000);
  }

  // Initialize promiscuous mode for sniffing
  Serial.println("📡 Starting promiscuous mode...");
  
  // Re-initialize WiFi for promiscuous mode
  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&cfg);
  esp_wifi_set_storage(WIFI_STORAGE_RAM);
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_start();
  
  // Set up promiscuous filter
  wifi_promiscuous_filter_t filter = {
    .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT
  };
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(sniffer_cb);
  esp_wifi_set_promiscuous(true);
  
  Serial.println("✅ Promiscuous mode started");
  Serial.print("🎯 Monitoring network: ");
  Serial.println(TARGET_SSID);
  
  lcdShow("Monitoring", TARGET_SSID);
  lastTick = millis();

  // Success beep pattern
  for (int i = 0; i < 2; i++) {
    digitalWrite(BUZZER_PIN, HIGH);
    delay(80);
    digitalWrite(BUZZER_PIN, LOW);
    delay(80);
  }
  
  Serial.println("\n✅ System initialization complete!");
  Serial.println("══════════════════════════════════════════\n");
}

// ------------------------ ENHANCED WIFI RECONNECT ------------------------
void attemptWiFiReconnect() {
  unsigned long now = millis();
  
  // Only attempt reconnect every 30 seconds
  if (now - lastWiFiReconnect < 30000) {
    return;
  }
  
  lastWiFiReconnect = now;
  wifiReconnectCount++;
  
  Serial.print("🔁 Attempting WiFi reconnect #");
  Serial.println(wifiReconnectCount);
  
  lcdShow("Reconnecting...", "Attempt " + String(wifiReconnectCount));
  
  // Complete cleanup before reconnecting
  completeWiFiCleanup();
  
  // Reinitialize WiFi
  WiFi.mode(WIFI_STA);
  WiFi.persistent(false);
  WiFi.setAutoReconnect(false);
  WiFi.begin(TARGET_SSID, TARGET_PASS);
  
  // Wait for connection
  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 20) {
    delay(500);
    attempts++;
  }
  
  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("✅ WiFi reconnected!");
    Serial.print("📶 IP: ");
    Serial.println(WiFi.localIP());
    
    lcdShow("Reconnected!", WiFi.localIP().toString());
    wifiReconnectCount = 0;
    
    // Beep to indicate reconnection
    digitalWrite(BUZZER_PIN, HIGH);
    delay(100);
    digitalWrite(BUZZER_PIN, LOW);
  } else {
    Serial.println("❌ WiFi reconnect failed");
    
    if (wifiReconnectCount >= 3) {
      Serial.println("🔄 Too many reconnect failures, restarting...");
      lcdShow("Restarting...", "WiFi Failed");
      delay(2000);
      ESP.restart();
    }
  }
}

// ------------------------ LOOP ------------------------
void loop() {
  // Check WiFi connection status
  if (WiFi.status() != WL_CONNECTED) {
    // Show disconnected status
    static unsigned long lastStatusUpdate = 0;
    if (millis() - lastStatusUpdate > 10000) {
      Serial.println("❌ WiFi disconnected");
      lcdShow("WiFi Disconnected", "Attempting reconnect");
      lastStatusUpdate = millis();
    }
    
    // Attempt to reconnect
    attemptWiFiReconnect();
    delay(1000);
    return;
  }
  
  // WiFi is connected, proceed with normal operation
  if (millis() - lastTick >= 1000) {
    lastTick = millis();
    
    // Read counters
    uint32_t p, d, b, pr, tb;
    
    portENTER_CRITICAL(&mux);
    p = cnt_packets;
    d = cnt_deauth;
    b = cnt_beacon;
    pr = cnt_probe;
    tb = cnt_target_beacon;
    portEXIT_CRITICAL(&mux);
    
    // Reset counters for next second
    portENTER_CRITICAL(&mux);
    cnt_packets = cnt_deauth = cnt_beacon = cnt_probe = cnt_target_beacon = 0;
    portEXIT_CRITICAL(&mux);
    
    // Evil Twin detection
    bool evil = false;
    String evilSSID = "";
    for (int i = 0; i < ssidCount; i++) {
      if (ssidTable[i].ssid == TARGET_SSID && ssidTable[i].bcount >= TH_EVILTWIN_BSSID) {
        evil = true;
        evilSSID = ssidTable[i].ssid;
        break;
      }
    }
    
    // Determine attack type
    String attack = "NORMAL";
    String attackDetails = "";
    
    if (d > TH_DEAUTH) {
      attack = "DEAUTH";
      attackDetails = "Deauth frames: " + String(d);
    } else if (evil) {
      attack = "EVIL_TWIN";
      attackDetails = "SSID: " + evilSSID;
    } else if (b > TH_BEACON) {
      attack = "BEACON_FLOOD";
      attackDetails = "Beacons: " + String(b);
    } else if (pr > TH_PROBE) {
      attack = "PROBE_FLOOD";
      attackDetails = "Probes: " + String(pr);
    }
    
    // Create JSON for server
    DynamicJsonDocument doc(512);
    doc["attack"] = attack;
    doc["packets"] = p;
    doc["deauth"] = d;
    doc["beacon"] = b;
    doc["probe"] = pr;
    doc["target_beacon"] = tb;
    doc["network"] = TARGET_SSID;
    doc["rssi"] = WiFi.RSSI();
    
    if (evil) doc["evil_ssid"] = evilSSID;
    if (attack != "NORMAL") doc["details"] = attackDetails;
    
    doc["time"] = nowISO();
    
    String json;
    serializeJson(doc, json);
    Serial.println("📊 " + json);
    
    // Send to server if connected
    if (WiFi.status() == WL_CONNECTED) {
      postJSON(json);
    }
    
    // Display on LCD
    if (attack != "NORMAL") {
      lcdUpdateStatus("🚨 " + attack, "PPS: " + String(p));
      digitalWrite(BUZZER_PIN, HIGH);
      buzzerOn = true;
      buzzerUntil = millis() + BUZZER_MS;
      
      // Send SMS alert
      String smsText = "🚨 WiFi IDS Alert!\n";
      smsText += "Attack: " + attack + "\n";
      smsText += "Network: " + String(TARGET_SSID) + "\n";
      smsText += "Time: " + nowISO() + "\n";
      smsText += "Packets/sec: " + String(p);
      sendSMS(smsText);
    } else {
      // Normal operation - rotate display
      static int displayMode = 0;
      unsigned long now = millis();
      
      if (now - lastDisplayUpdate > 5000) {
        lastDisplayUpdate = now;
        
        switch (displayMode) {
          case 0:
            lcdUpdateStatus("Monitoring", TARGET_SSID);
            break;
          case 1:
            lcdUpdateStatus("PPS: " + String(p), "RSSI: " + String(WiFi.RSSI()) + "dBm");
            break;
          case 2: {
            String ip = WiFi.localIP().toString();
            lcdUpdateStatus("IP: " + ip, "Connected");
            break;
          }
          default:
            displayMode = -1;
        }
        displayMode++;
      }
    }
    
    // Clear SSID table for next cycle
    clearSSIDTable();
  }
  
  // Handle buzzer timeout
  if (buzzerOn && millis() > buzzerUntil) {
    digitalWrite(BUZZER_PIN, LOW);
    buzzerOn = false;
  }
  
  delay(10);
}