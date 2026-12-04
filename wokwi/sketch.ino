/*
  Smart Access Control System — ESP32 firmware (Wokwi simulation)
  Programming on IoT, project work

  Hardware (see diagram.json):
    RFID cards  -> two push buttons emulate the RC522 reader (Wokwi has no RC522 part):
                   "VALID CARD"   (GPIO 4)  = registered card 04A1B2C3
                   "UNKNOWN CARD" (GPIO 16) = unregistered card 9F3E7A11
                   Hold VALID CARD for 3 s while DISARMED = arm request.
                   Any UID can also be typed in the Serial Monitor: card 04B7C8D9
    PIR HC-SR501  -> GPIO 27   (click the sensor in Wokwi to simulate motion)
    Reed switch   -> GPIO 14   (slide switch, INPUT_PULLUP: LOW = door closed, HIGH = door open)
    Servo SG90    -> GPIO 13   (lock: 0 deg locked, 90 deg unlocked)
    Buzzer        -> GPIO 25   (siren)
    LED red       -> GPIO 26   (armed / alarm)
    LED green     -> GPIO 33   (disarmed / access granted)

  Network: Wi-Fi "Wokwi-GUEST" -> MQTT broker broker.hivemq.com:1883
  Topics (prefix itu/sacs/):  home/door/state, home/motion, home/access/log,
                              home/alarm/state, home/alarm/cmd (subscribe), home/device/status (LWT)

  States: DISARMED -> EXIT_DELAY (20 s) -> ARMED -> ENTRY_DELAY (15 s) -> ALARM
*/
#include <WiFi.h>
#include <PubSubClient.h>
#include <ESP32Servo.h>

// ---------------- pins ----------------
const int PIN_CARD_VALID   = 4;
const int PIN_CARD_UNKNOWN = 16;
const int PIN_PIR          = 27;
const int PIN_REED         = 14;
const int PIN_SERVO        = 13;
const int PIN_BUZZER       = 25;
const int PIN_LED_RED      = 26;
const int PIN_LED_GREEN    = 33;

// ---------------- settings ----------------
const char* WIFI_SSID   = "Wokwi-GUEST";
const char* WIFI_PASS   = "";
const char* MQTT_HOST   = "broker.hivemq.com";
const int   MQTT_PORT   = 1883;
const char* TOPIC_BASE  = "itu/sacs/";

const unsigned long EXIT_DELAY_MS  = 20000;
const unsigned long ENTRY_DELAY_MS = 15000;
const unsigned long UNLOCK_MS      = 5000;
const unsigned long HOLD_TO_ARM_MS = 3000;
const unsigned long DEBOUNCE_MS    = 50;
const unsigned long PIR_POLL_MS    = 100;
const unsigned long HEARTBEAT_MS   = 30000;

const char* AUTHORIZED[] = {"04A1B2C3", "04B7C8D9", "04C2D3E4"};
const int N_AUTH = 3;
const char* VALID_CARD_UID   = "04A1B2C3";
const char* UNKNOWN_CARD_UID = "9F3E7A11";

// ---------------- state ----------------
enum State { DISARMED, EXIT_DELAY, ARMED, ENTRY_DELAY, ALARM };
const char* STATE_NAME[] = {"DISARMED", "EXIT_DELAY", "ARMED", "ENTRY_DELAY", "ALARM"};
const char* STATE_TOPIC_VAL[] = {"disarmed", "exit_delay", "armed", "entry_delay", "triggered"};
State state = DISARMED;
unsigned long stateSince = 0, unlockUntil = 0, lastPirPoll = 0, lastHeartbeat = 0, lastBlink = 0;
bool doorOpen = false, lastReedRaw = false, pirActive = false;
unsigned long reedChangedAt = 0, doorOpenedAt = 0;
unsigned long cardValidPressedAt = 0;
bool cardValidDown = false, armedByHold = false;
unsigned long eventCounter = 0;
volatile bool validPressFlag = false, unknownPressFlag = false;
void IRAM_ATTR isrValid()   { validPressFlag = true; }
void IRAM_ATTR isrUnknown() { unknownPressFlag = true; }

WiFiClient net;
PubSubClient mqtt(net);
Servo lockServo;
String deviceId;

// ---------------- helpers ----------------
String ts() {                         // time since boot, hh:mm:ss.mmm
  unsigned long ms = millis();
  char buf[20];
  snprintf(buf, sizeof(buf), "%02lu:%02lu:%02lu.%03lu", ms / 3600000, (ms / 60000) % 60, (ms / 1000) % 60, ms % 1000);
  return String(buf);
}

void logLine(const String& msg) { Serial.println("[" + ts() + "] " + msg); }

void publish(const char* topic, const String& payload, bool retained = false) {
  String full = String(TOPIC_BASE) + topic;
  if (mqtt.connected()) {
    mqtt.publish(full.c_str(), payload.c_str(), retained);
    logLine("MQTT pub " + full + " " + payload);
  } else {
    logLine("MQTT offline, not sent: " + full + " " + payload);
  }
}

// CSV line for the event log (the same fields Node-RED writes to SQLite)
void eventLog(const char* event, const char* uid, const char* result, float doorDur = 0) {
  eventCounter++;
  Serial.printf("EVENT,%lu,%lu,%s,%s,%s,%s,%.1f\n", eventCounter, millis(), event, uid, result,
                STATE_NAME[state], doorDur);
}

void setLeds() {
  digitalWrite(PIN_LED_GREEN, state == DISARMED);
  digitalWrite(PIN_LED_RED, state == ARMED || state == ALARM);
}

void setState(State s, const char* reason) {
  if (s == state) return;
  logLine(String("STATE ") + STATE_NAME[state] + " -> " + STATE_NAME[s] + " (" + reason + ")");
  state = s;
  stateSince = millis();
  setLeds();
  if (s == ALARM) {
    tone(PIN_BUZZER, 1000);
    logLine("BUZZER ON - alarm, Telegram alert is sent by Node-RED");
  } else {
    noTone(PIN_BUZZER);
  }
  publish("home/alarm/state", STATE_TOPIC_VAL[s], true);
}

bool isAuthorized(const String& uid) {
  for (int i = 0; i < N_AUTH; i++) if (uid == AUTHORIZED[i]) return true;
  return false;
}

void unlockDoor() {
  lockServo.write(90);
  unlockUntil = millis() + UNLOCK_MS;
  logLine("SERVO unlock (5 s)");
}

// ---------------- inputs ----------------
void onCard(const String& uid, bool hold) {
  bool ok = isAuthorized(uid);
  logLine("RFID UID=" + uid + (ok ? " -> GRANTED" : " -> DENIED (unknown card)"));
  eventLog("card_scan", uid.c_str(), ok ? "granted" : "denied");
  publish("home/access/log", "{\"uid\":\"" + uid + "\",\"result\":\"" + (ok ? "granted" : "denied") +
                             "\",\"ms\":" + String(millis()) + "}");
  if (!ok) {                                  // short double beep, door stays locked
    tone(PIN_BUZZER, 400, 120);
    return;
  }
  if (state == ARMED || state == ENTRY_DELAY || state == ALARM) {
    setState(DISARMED, "valid card");
    unlockDoor();
  } else if (state == DISARMED && hold) {
    setState(EXIT_DELAY, "card held 3 s (arm request)");
  } else {
    unlockDoor();
  }
}

void onDoor(bool open) {
  doorOpen = open;
  if (open) {
    doorOpenedAt = millis();
    logLine("REED door OPEN");
    eventLog("door_open", "", "");
    publish("home/door/state", "open");
    if (state == ARMED) setState(ENTRY_DELAY, "door opened while armed");
  } else {
    float dur = (millis() - doorOpenedAt) / 1000.0;
    logLine("REED door CLOSED (open " + String(dur, 1) + " s)");
    eventLog("door_close", "", "", dur);
    publish("home/door/state", "closed");
  }
}

void onMotion() {
  logLine("PIR motion DETECTED");
  eventLog("motion", "", "");
  publish("home/motion", "detected");
  if (state == ARMED) setState(ENTRY_DELAY, "motion while armed");
}

void onCommand(const String& cmd) {
  logLine("CMD " + cmd);
  if (cmd == "arm" && state == DISARMED) setState(EXIT_DELAY, "arm command");
  else if (cmd == "disarm" && state != DISARMED) setState(DISARMED, "disarm command");
  else if (cmd == "unlock") unlockDoor();
  else if (cmd == "status") logLine(String("STATUS state=") + STATE_NAME[state] + " door=" + (doorOpen ? "open" : "closed") +
                                    " wifi=" + (WiFi.isConnected() ? "up" : "down") + " mqtt=" + (mqtt.connected() ? "up" : "down"));
}

void mqttCallback(char* topic, byte* payload, unsigned int len) {
  String msg;
  for (unsigned int i = 0; i < len; i++) msg += (char)payload[i];
  logLine(String("MQTT recv ") + topic + " " + msg);
  onCommand(msg);
}

// ---------------- network ----------------
void connectWiFi() {
  logLine("WiFi connecting to " + String(WIFI_SSID));
  WiFi.begin(WIFI_SSID, WIFI_PASS, 6);
  unsigned long t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 10000) delay(100);
  logLine(WiFi.isConnected() ? "WiFi connected, IP " + WiFi.localIP().toString() : "WiFi not available, working offline");
}

void connectMqtt() {
  if (!WiFi.isConnected() || mqtt.connected()) return;
  static unsigned long lastTry = 0;
  if (millis() - lastTry < 5000) return;
  lastTry = millis();
  String lwt = String(TOPIC_BASE) + "home/device/status";
  if (mqtt.connect(deviceId.c_str(), lwt.c_str(), 1, true, "offline")) {
    mqtt.subscribe((String(TOPIC_BASE) + "home/alarm/cmd").c_str(), 1);
    logLine("MQTT connected to " + String(MQTT_HOST) + ", subscribed to home/alarm/cmd");
    publish("home/device/status", "online", true);
    publish("home/alarm/state", STATE_TOPIC_VAL[state], true);
  } else {
    logLine("MQTT connect failed, rc=" + String(mqtt.state()));
  }
}

// ---------------- setup / loop ----------------
void setup() {
  Serial.begin(115200);
  pinMode(PIN_CARD_VALID, INPUT_PULLUP);
  pinMode(PIN_CARD_UNKNOWN, INPUT_PULLUP);
  attachInterrupt(digitalPinToInterrupt(PIN_CARD_VALID), isrValid, FALLING);
  attachInterrupt(digitalPinToInterrupt(PIN_CARD_UNKNOWN), isrUnknown, FALLING);
  pinMode(PIN_PIR, INPUT);
  pinMode(PIN_REED, INPUT_PULLUP);
  pinMode(PIN_LED_RED, OUTPUT);
  pinMode(PIN_LED_GREEN, OUTPUT);
  pinMode(PIN_BUZZER, OUTPUT);
  lockServo.attach(PIN_SERVO, 500, 2400);
  lockServo.write(0);
  deviceId = "sacs-esp32-" + String((uint32_t)ESP.getEfuseMac(), HEX);

  Serial.println();
  logLine("Smart Access Control System started (" + deviceId + ")");
  Serial.println("EVENT,id,ms,event,uid,result,state,door_open_s");
  Serial.println("Serial commands: arm | disarm | unlock | status | card <UID>");

  lastReedRaw = digitalRead(PIN_REED) == HIGH;
  doorOpen = lastReedRaw;
  setLeds();
  connectWiFi();
  mqtt.setServer(MQTT_HOST, MQTT_PORT);
  mqtt.setCallback(mqttCallback);
  mqtt.setKeepAlive(60);        // tolerate slow simulation
  mqtt.setSocketTimeout(3);     // never block the alarm logic for long
  connectMqtt();
}

void loop() {
  unsigned long now = millis();

  // network keeps reconnecting in the background; alarm logic never waits for it
  if (!WiFi.isConnected()) {
    static unsigned long lastWifiTry = 0;
    if (now - lastWifiTry > 10000) { lastWifiTry = now; WiFi.reconnect(); }
  }
  connectMqtt();
  mqtt.loop();

  // RFID emulation: VALID CARD button (tap = card, hold 3 s while disarmed = arm).
  // Presses are latched by an interrupt, so even a very short tap is never missed.
  bool validDown = digitalRead(PIN_CARD_VALID) == LOW;
  if ((validPressFlag || validDown) && !cardValidDown) { cardValidDown = true; cardValidPressedAt = now; armedByHold = false; }
  validPressFlag = false;
  if (cardValidDown && validDown && !armedByHold && state == DISARMED && now - cardValidPressedAt >= HOLD_TO_ARM_MS) {
    armedByHold = true;
    onCard(VALID_CARD_UID, true);
  }
  if (cardValidDown && !validDown) {
    cardValidDown = false;
    if (!armedByHold) onCard(VALID_CARD_UID, false);
  }

  if (unknownPressFlag) { unknownPressFlag = false; onCard(UNKNOWN_CARD_UID, false); }

  // reed switch with 50 ms software debounce
  bool reedRaw = digitalRead(PIN_REED) == HIGH;
  if (reedRaw != lastReedRaw) { lastReedRaw = reedRaw; reedChangedAt = now; }
  if (reedRaw != doorOpen && now - reedChangedAt >= DEBOUNCE_MS) onDoor(reedRaw);

  // PIR polled every 100 ms, event on rising edge
  if (now - lastPirPoll >= PIR_POLL_MS) {
    lastPirPoll = now;
    bool pir = digitalRead(PIN_PIR) == HIGH;
    if (pir && !pirActive) onMotion();
    pirActive = pir;
  }

  // timers (re-read millis(): an input handler above may have just changed the state)
  now = millis();
  if (state == EXIT_DELAY && now - stateSince >= EXIT_DELAY_MS) setState(ARMED, "exit delay elapsed");
  if (state == ENTRY_DELAY && now - stateSince >= ENTRY_DELAY_MS) setState(ALARM, "entry delay elapsed, no valid card");
  if (unlockUntil && now >= unlockUntil) { lockServo.write(0); unlockUntil = 0; logLine("SERVO lock"); }

  // yellow-like indication during delays: blink red LED
  if ((state == EXIT_DELAY || state == ENTRY_DELAY) && now - lastBlink >= 250) {
    lastBlink = now;
    digitalWrite(PIN_LED_RED, !digitalRead(PIN_LED_RED));
  }
  if (state == ALARM && now - lastBlink >= 150) { lastBlink = now; digitalWrite(PIN_LED_RED, !digitalRead(PIN_LED_RED)); }

  // heartbeat (QoS 0)
  if (now - lastHeartbeat >= HEARTBEAT_MS) {
    lastHeartbeat = now;
    publish("home/device/heartbeat", "{\"uptime_s\":" + String(now / 1000) + ",\"state\":\"" + STATE_NAME[state] + "\"}");
  }

  // Serial Monitor commands
  if (Serial.available()) {
    String line = Serial.readStringUntil('\n');
    line.trim();
    if (line.startsWith("card ")) onCard(line.substring(5), false);
    else if (line.length()) onCommand(line);
  }
  delay(5);
}
