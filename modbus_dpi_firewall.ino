#include <WiFi.h>
#include <Wire.h>
#include <SPI.h>
#include <SD.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>

// ================= 1. Network & PLC Configuration =================
const char* WIFI_SSID     = "YOUR_WIFI_SSID";
const char* WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";

IPAddress plcIP(192, 168, 1, 100); // Replace with your PLC's IP address
const uint16_t MODBUS_PORT = 502;

// ================= 2. Pin Definitions =================
#define SD_CS_PIN     5
#define LED_GREEN_PIN 25
#define LED_RED_PIN   26
#define BUZZER_PIN    27

#define OLED_SDA      21
#define OLED_SCL      22
#define SCREEN_WIDTH  128
#define SCREEN_HEIGHT 64
Adafruit_SSD1306 display(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, -1);

// ================= 3. System State =================
WiFiServer proxyServer(MODBUS_PORT);
WiFiClient masterClient;
WiFiClient plcClient;

bool oledReady = false;
bool sdReady = false;
uint32_t allowedCount = 0;
uint32_t blockedCount = 0;
String lastEvent = "System Ready";
String lastAttackerIP = "SRC: None";

unsigned long greenOffTime = 0;
bool isGreenActive = false;

unsigned long alertEndTime = 0;
bool isAlertActive = false;

void updateOLED() {
  if (!oledReady) return;
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);

  display.setCursor(0, 0);
  display.println("OT MODBUS DPI FIREWALL");
  display.drawLine(0, 10, 128, 10, SSD1306_WHITE);

  display.setCursor(0, 14);
  display.print("IP: ");
  display.println(WiFi.localIP());

  display.setCursor(0, 26);
  display.print("ALLOW: ");
  display.print(allowedCount);
  display.print(" | BLOCK: ");
  display.println(blockedCount);

  display.drawLine(0, 38, 128, 38, SSD1306_WHITE);
  display.setCursor(0, 42);
  display.println(lastEvent);
  display.setCursor(0, 53);
  display.println(lastAttackerIP);

  display.display();
}

void logToSD(String action, String srcIP, uint8_t funcCode, uint16_t transID) {
  if (!sdReady) return;
  File logFile = SD.open("/security_log.csv", FILE_APPEND);
  if (logFile) {
    logFile.print(millis());
    logFile.print(",");
    logFile.print(action);
    logFile.print(",");
    logFile.print(srcIP);
    logFile.print(",0x");
    logFile.print(transID, HEX);
    logFile.print(",0x");
    if (funcCode < 0x10) logFile.print("0");
    logFile.println(funcCode, HEX);
    logFile.close();
  }
}

bool isReadFunctionAllowed(uint8_t fc) {
  return (fc == 0x01 || fc == 0x02 || fc == 0x03 || fc == 0x04);
}

void sendModbusException(WiFiClient &client, uint8_t *reqHeader, uint8_t funcCode, uint8_t exceptionCode) {
  uint8_t excResponse[9];
  excResponse[0] = reqHeader[0];
  excResponse[1] = reqHeader[1];
  excResponse[2] = 0x00;
  excResponse[3] = 0x00;
  excResponse[4] = 0x00;
  excResponse[5] = 0x03;
  excResponse[6] = reqHeader[6];
  excResponse[7] = funcCode | 0x80;
  excResponse[8] = exceptionCode;
  client.write(excResponse, 9);
}

void setup() {
  Serial.begin(115200);
  pinMode(BUZZER_PIN, OUTPUT);
  pinMode(LED_GREEN_PIN, OUTPUT);
  pinMode(LED_RED_PIN, OUTPUT);

  // Power-on Self-Test (1000ms) then turn everything OFF
  digitalWrite(LED_GREEN_PIN, HIGH);
  digitalWrite(LED_RED_PIN, HIGH);
  tone(BUZZER_PIN, 2000);
  delay(1000);
  digitalWrite(LED_GREEN_PIN, LOW);
  digitalWrite(LED_RED_PIN, LOW);
  noTone(BUZZER_PIN);

  // Explicit I2C initialization for OLED
  Wire.begin(OLED_SDA, OLED_SCL);
  if (display.begin(SSD1306_SWITCHCAPVCC, 0x3C)) {
    oledReady = true;
    updateOLED();
  }

  if (SD.begin(SD_CS_PIN, SPI, 4000000)) {
    sdReady = true;
    if (!SD.exists("/security_log.csv")) {
      File f = SD.open("/security_log.csv", FILE_WRITE);
      if (f) {
        f.println("Timestamp_ms,Action,Source_IP,Transaction_ID,Function_Code");
        f.close();
      }
    }
  }

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  while (WiFi.status() != WL_CONNECTED) {
    delay(400);
  }

  proxyServer.begin();
  updateOLED();
}

void loop() {
  // Turn off Green LED after 1000ms of ALLOW event
  if (isGreenActive && millis() >= greenOffTime) {
    digitalWrite(LED_GREEN_PIN, LOW);
    isGreenActive = false;
  }

  // Turn off Red LED & Buzzer after 1500ms of BLOCK event
  if (isAlertActive && millis() >= alertEndTime) {
    digitalWrite(LED_RED_PIN, LOW);
    noTone(BUZZER_PIN);
    isAlertActive = false;
  }

  if (proxyServer.hasClient()) {
    if (!masterClient || !masterClient.connected()) {
      if (masterClient) masterClient.stop();
      masterClient = proxyServer.available();
    } else {
      WiFiClient extraClient = proxyServer.available();
      extraClient.stop();
    }
  }

  if (masterClient && masterClient.connected() && masterClient.available()) {
    uint8_t buffer[260];
    int len = masterClient.read(buffer, sizeof(buffer));

    if (len >= 8) {
      uint16_t transID = (buffer[0] << 8) | buffer[1];
      uint8_t funcCode = buffer[7];
      String srcIP = masterClient.remoteIP().toString();

      if (isReadFunctionAllowed(funcCode)) {
        if (!plcClient.connected()) {
          plcClient.connect(plcIP, MODBUS_PORT);
        }

        if (plcClient.connected()) {
          plcClient.write(buffer, len);
          allowedCount++;
          lastEvent = "ALLOW FC: 0x0" + String(funcCode, HEX);
          lastAttackerIP = "SRC: " + srcIP;

          // Pulse Green LED for 1000ms on valid read
          digitalWrite(LED_GREEN_PIN, HIGH);
          isGreenActive = true;
          greenOffTime = millis() + 1000;

          logToSD("ALLOW", srcIP, funcCode, transID);
          updateOLED();
        } else {
          lastEvent = "ERR: PLC Unreachable";
          updateOLED();
        }
      } else {
        blockedCount++;
        char fcHex[6];
        sprintf(fcHex, "0x%02X", funcCode);
        lastEvent = "BLOCKED FC: " + String(fcHex);
        lastAttackerIP = "SRC: " + srcIP;

        // Trigger Red LED & Buzzer for 1500ms on blocked write
        digitalWrite(LED_GREEN_PIN, LOW);
        isGreenActive = false;
        digitalWrite(LED_RED_PIN, HIGH);
        tone(BUZZER_PIN, 2000);
        isAlertActive = true;
        alertEndTime = millis() + 1500;

        logToSD("BLOCK", srcIP, funcCode, transID);
        updateOLED();

        sendModbusException(masterClient, buffer, funcCode, 0x01);
      }
    }
  }

  if (plcClient && plcClient.connected() && plcClient.available()) {
    uint8_t respBuffer[260];
    int respLen = plcClient.read(respBuffer, sizeof(respBuffer));
    if (respLen > 0 && masterClient && masterClient.connected()) {
      masterClient.write(respBuffer, respLen);
    }
  }
}