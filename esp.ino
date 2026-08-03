/*
   ========= ESP32 WI-FI IDS (FIXED CONNECTION VERSION) =========
   Hotspot to connect: SSID = ganesh   Password = ganesh@123
   Detects:
     ✔ Deauth Attack
     ✔ Beacon Flood
     ✔ Probe Flood
     ✔ Evil Twin (Multiple BSSID with same SSID)

   Extra Features:
     ✔ Automatic WiFi Reconnect
     ✔ NVS corruption fix
     ✔ SIM800L SMS alerts
     ✔ LCD Display (I2C)
     ✔ Buzzer (30 sec)
     ✔ Sends JSON to dashboard server
     ✔ NTP timestamp
*/

#include <WiFi.h>
#include <WiFiClient.h>
#include "esp_wifi.h"
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include "time.h"
#include "nvs_flash.h"
#include <nvs.h>

// ------------------------ USER CONFIG ------------------------
const char* WIFI_SSID = "seetha";
const char* WIFI_PASS = "seetha@123";

const char* SERVER_HOST = "10.127.1.222";
const uint16_t SERVER_PORT = 3000;
const char* SERVER_PATH = "/api/alert";

#define ALERT_PHONE "+919148334763"

#define SIM_RX_PIN 15
#define SIM_TX_PIN 18
#define BUZZER_PIN 13

LiquidCrystal_I2C lcd(0x27, 16, 2);
HardwareSerial SIM(1);

// Attack thresholds
const int TH_DEAUTH = 5;
const int TH_BEACON = 60;
const int TH_PROBE  = 40;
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

// SSID → multiple BSSID detection
#define MAX_SSIDS 60
#define MAX_BSSIDS_PER_SSID 12

struct SSIDEntry {
  String ssid;
  String bssids[MAX_BSSIDS_PER_SSID];
  int bcount;
} ssidTable[MAX_SSIDS];

int ssidCount = 0;

// timing
unsigned long lastTick = 0;
bool buzzerOn = false;
unsigned long buzzerUntil = 0;
bool ntpSynced = false;


// ------------------------ LCD HELPERS ------------------------
void lcdShow(String a, String b) {
  lcd.clear();
  lcd.setCursor(0, 0); lcd.print(a.substring(0, 16));
  lcd.setCursor(0, 1); lcd.print(b.substring(0, 16));
}


// ------------------------ TIME ------------------------
void syncTime() {
  configTime(19800, 0, "pool.ntp.org", "time.google.com");
  lcdShow("Syncing time...", "");
  delay(1500);

  struct tm tm;
  if (getLocalTime(&tm, 4000)) {
    ntpSynced = true;
    Serial.println("NTP Time Synced ✔");
  } else {
    Serial.println("NTP Sync Failed");
  }
}

String nowISO() {
  if (!ntpSynced) return String(millis());
  struct tm timeinfo;
  if (!getLocalTime(&timeinfo)) return String(millis());

  char buf[40];
  strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &timeinfo);
  return String(buf);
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
      for (int i = 0; i < l; i++) s += char(payload[pos + i]);
      return s;
    }
    pos += l;
  }
  return "";
}


// ------------------------ SNIFFER CALLBACK ------------------------
void sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
  const wifi_promiscuous_pkt_t *p = (wifi_promiscuous_pkt_t*)buf;
  if (!p) return;

  const uint8_t *data = p->payload;
  int len = p->rx_ctrl.sig_len;
  if (len < 24) return;

  portENTER_CRITICAL(&mux);
  cnt_packets++;
  portEXIT_CRITICAL(&mux);

  uint8_t fc0 = data[0];
  uint8_t subtype = (fc0 & 0xF0) >> 4;
  uint8_t ftype   = (fc0 & 0x0C) >> 2;

  if (ftype != 0) return;  // Only management frames

  if (subtype == 12) { // Deauth
    portENTER_CRITICAL(&mux);
    cnt_deauth++;
    portEXIT_CRITICAL(&mux);
  }

  if (subtype == 8) { // Beacon
    portENTER_CRITICAL(&mux);
    cnt_beacon++;
    portEXIT_CRITICAL(&mux);

    String ssid = parseSSID(data, len);
    String bssid = macToStr(data + 16);
    addSSIDBSSID(ssid, bssid);
  }

  if (subtype == 4) { // Probe request
    portENTER_CRITICAL(&mux);
    cnt_probe++;
    portEXIT_CRITICAL(&mux);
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

  simCmd("AT", "OK");
  simCmd("AT+CMGF=1", "OK");

  SIM.print("AT+CMGS=\"");
  SIM.print(ALERT_PHONE);
  SIM.println("\"");
  delay(300);

  SIM.print(text);
  delay(300);
  SIM.write(26);

  lastSmsAt = millis();
  return true;
}


// ------------------------ SEND TO SERVER ------------------------
bool postJSON(String json) {
  WiFiClient client;

  if (!client.connect(SERVER_HOST, SERVER_PORT)) {
    Serial.println("Server connect FAILED");
    return false;
  }

  String req =
    String("POST ") + SERVER_PATH + " HTTP/1.1\r\n"
    "Host: " + SERVER_HOST + "\r\n"
    "Content-Type: application/json\r\n"
    "Content-Length: " + json.length() + "\r\n\r\n" +
    json;

  client.print(req);
  return true;
}


// ------------------------ WIFI INITIALIZATION ------------------------
void initWiFi() {
  Serial.println("\n=== Initializing WiFi ===");
  
  // First, completely clear any stored WiFi credentials
  WiFi.disconnect(true, true);  // This erases stored credentials
  delay(1000);
  
  // Restore WiFi to default state
  esp_wifi_restore();
  delay(500);
  
  // Initialize WiFi in STA mode
  WiFi.mode(WIFI_STA);
  
  // Disable persistent storage to prevent saving credentials
  WiFi.persistent(false);
  
  // Don't auto reconnect (we'll handle it manually)
  WiFi.setAutoReconnect(false);
  
  Serial.print("Connecting to SSID: ");
  Serial.println(WIFI_SSID);
  
  lcdShow("Connecting...", String(WIFI_SSID));
  
  // Start connection
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  
  // Wait for connection with timeout
  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 30) {
    Serial.print(".");
    lcd.setCursor(attempts % 16, 1);
    lcd.print(".");
    delay(500);
    attempts++;
  }
  
  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("\nWiFi Connected!");
    Serial.print("IP Address: ");
    Serial.println(WiFi.localIP());
    lcdShow("Connected!", WiFi.localIP().toString());
  } else {
    Serial.println("\nWiFi Connection FAILED!");
    lcdShow("WiFi Failed", "Check SSID/Pass");
    // Don't proceed if WiFi failed
    while (1) {
      delay(1000);
      Serial.println("WiFi failed - restart or check credentials");
    }
  }
  
  delay(2000);
}


// ------------------------ SETUP ------------------------
void setup() {
  Serial.begin(115200);
  delay(200);
  
  Serial.println("\n\n=== ESP32 WiFi IDS Starting ===");
  Serial.println("Clearing all previous WiFi settings...");

  // Initialize NVS (Non-Volatile Storage)
  esp_err_t ret = nvs_flash_init();
  if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    // NVS partition was truncated and needs to be erased
    Serial.println("Erasing NVS partition...");
    ESP_ERROR_CHECK(nvs_flash_erase());
    ret = nvs_flash_init();
  }
  ESP_ERROR_CHECK(ret);

  // Initialize hardware
  Wire.begin(21, 22);
  lcd.init();
  lcd.backlight();
  lcdShow("WiFi IDS", "Starting...");
  
  SIM.begin(9600, SERIAL_8N1, SIM_RX_PIN, SIM_TX_PIN);
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(BUZZER_PIN, LOW);

  // Initialize WiFi
  initWiFi();
  
  // Sync time
  syncTime();

  // Enable promiscuous mode for packet sniffing
  Serial.println("Starting promiscuous mode...");
  
  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&cfg);
  esp_wifi_set_storage(WIFI_STORAGE_RAM);
  esp_wifi_set_mode(WIFI_MODE_STA);
  esp_wifi_start();
  
  // Set up promiscuous filter
  wifi_promiscuous_filter_t filter;
  filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(sniffer_cb);
  esp_wifi_set_promiscuous(true);
  
  Serial.println("Promiscuous mode started");
  lcdShow("Monitoring...", "Ready");
  
  lastTick = millis();
  
  // Blink LED to show ready
  for (int i = 0; i < 3; i++) {
    digitalWrite(BUZZER_PIN, HIGH);
    delay(100);
    digitalWrite(BUZZER_PIN, LOW);
    delay(100);
  }
}


// ------------------------ LOOP ------------------------
void loop() {
  // Check WiFi connection status
  if (WiFi.status() != WL_CONNECTED) {
    static unsigned long lastReconnectAttempt = 0;
    static int reconnectCount = 0;
    
    if (millis() - lastReconnectAttempt > 10000 || lastReconnectAttempt == 0) {
      Serial.println("WiFi disconnected! Attempting reconnect...");
      lcdShow("WiFi Lost!", "Reconnecting...");
      
      WiFi.disconnect();
      delay(100);
      WiFi.reconnect();
      
      lastReconnectAttempt = millis();
      reconnectCount++;
      
      if (reconnectCount > 5) {
        Serial.println("Multiple reconnects failed. Restarting...");
        lcdShow("Restarting...", "");
        delay(2000);
        ESP.restart();
      }
    }
  } else {
    // WiFi is connected, proceed normally
    if (millis() - lastTick >= 1000) {
      lastTick = millis();
      
      uint32_t p, d, b, pr;
      
      portENTER_CRITICAL(&mux);
      p = cnt_packets;
      d = cnt_deauth;
      b = cnt_beacon;
      pr = cnt_probe;
      portEXIT_CRITICAL(&mux);
      
      // EVIL TWIN detection
      bool evil = false;
      String evilSSID = "";
      for (int i = 0; i < ssidCount; i++) {
        if (ssidTable[i].bcount >= TH_EVILTWIN_BSSID) {
          evil = true;
          evilSSID = ssidTable[i].ssid;
          break;
        }
      }
      
      String attack = "NORMAL";
      if (d > TH_DEAUTH) attack = "DEAUTH";
      else if (evil && b > 15) attack = "EVIL_TWIN";
      else if (b > TH_BEACON) attack = "BEACON_FLOOD";
      else if (pr > TH_PROBE) attack = "PROBE_FLOOD";
      
      // Create JSON payload
      String json = "{";
      json += "\"attack\":\"" + attack + "\",";
      json += "\"packets\":" + String(p) + ",";
      json += "\"deauth\":" + String(d) + ",";
      json += "\"beacon\":" + String(b) + ",";
      json += "\"probe\":" + String(pr) + ",";
      
      if (evil) json += "\"ssid\":\"" + evilSSID + "\",";
      json += "\"time\":\"" + nowISO() + "\"";
      json += "}";
      
      Serial.println(json);
      
      // Send to server if connected
      if (WiFi.status() == WL_CONNECTED) {
        postJSON(json);
      }
      
      // Display on LCD and trigger alerts
      if (attack != "NORMAL") {
        lcdShow("ALERT: " + attack, "PPS:" + String(p));
        digitalWrite(BUZZER_PIN, HIGH);
        buzzerOn = true;
        buzzerUntil = millis() + BUZZER_MS;
        
        sendSMS("WiFi IDS ALERT: " + attack + " Detected!");
      } else {
        // Show normal status with connection info
        if (WiFi.status() == WL_CONNECTED) {
          String ip = WiFi.localIP().toString();
          lcdShow("Monitoring", "IP:" + ip.substring(ip.lastIndexOf('.') + 1));
        } else {
          lcdShow("Monitoring", "No WiFi");
        }
      }
      
      // Reset counters
      portENTER_CRITICAL(&mux);
      cnt_packets = cnt_deauth = cnt_beacon = cnt_probe = 0;
      portEXIT_CRITICAL(&mux);
      
      clearSSIDTable();
    }
  }
  
  // Handle buzzer timeout
  if (buzzerOn && millis() > buzzerUntil) {
    digitalWrite(BUZZER_PIN, LOW);
    buzzerOn = false;
  }
  
  // Small delay to prevent watchdog issues
  delay(10);
}