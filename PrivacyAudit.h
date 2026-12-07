// PrivacyAudit.h  —  MadHatter "Privacy Auditor" module (passive, RX-only)
// ---------------------------------------------------------------------------
// Shows what the devices AROUND YOU (phones, laptops, watches — including your
// own) are leaking over the air via 802.11 probe requests. A phone that isn't
// connected keeps shouting the names of networks it remembers ("is MyHomeWiFi
// here? is StarbucksWiFi here?"). That Preferred Network List is a location
// fingerprint: it can out your home, workplace, gym, hotels you've stayed at.
//
// This module is 100% receive-only — it transmits NOTHING. It just listens on
// all 2.4 GHz channels, groups probe requests by the client MAC that sent them,
// and lists the SSIDs each one is asking for, flagging whether the MAC is
// randomized. Point it at yourself first: run it, watch your phone appear, see
// what it leaks, then go forget those saved networks.
//
// Drop-in for MadHatter. It installs its own promiscuous RX callback on enter()
// and removes it on exit(), so it coexists with your Sniff/Handshake screens as
// long as only one is active at a time (which your single-button UI guarantees).
//
// NOTE: ESP32-S3 is 2.4 GHz ONLY. Devices probing solely on 5 GHz won't appear.
#pragma once
#include <Arduino.h>
#include <U8g2lib.h>
#include <WiFi.h>
#include "esp_wifi.h"

namespace PrivacyAudit {

// ---- tunables --------------------------------------------------------------
static const uint8_t  MAX_CLIENTS   = 24;   // distinct client MACs we track
static const uint8_t  MAX_SSIDS     = 6;    // distinct SSIDs stored per client
static const uint8_t  SSID_MAXLEN   = 24;   // chars kept per SSID
static const uint32_t HOP_MS        = 250;  // channel-hop interval
static const uint32_t CLIENT_TTL_MS = 60000;// drop a client unseen this long

struct Client {
  uint8_t  mac[6];
  bool     randomized;                       // locally-administered bit set
  int8_t   rssi;
  uint8_t  ssidCount;
  char     ssids[MAX_SSIDS][SSID_MAXLEN + 1];
  uint32_t lastSeenMs;
  bool     used;
};

static Client     s_clients[MAX_CLIENTS];
static volatile uint16_t s_probeTotal = 0;
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static uint8_t    s_chan = 1;
static uint32_t   s_lastHop = 0;
static int        s_scrollTop = 0;           // which client row is at the top
static bool       s_active = false;

// 2.4 GHz channels to sweep (1–13; drop 12/13 if your region forbids them)
static const uint8_t CHANS[] = {1, 6, 11, 2, 7, 3, 8, 4, 9, 5, 10, 13};
static const uint8_t CHANS_N = sizeof(CHANS) / sizeof(CHANS[0]);
static uint8_t s_chanIdx = 0;

static inline bool macEq(const uint8_t* a, const uint8_t* b) {
  for (int i = 0; i < 6; i++) if (a[i] != b[i]) return false;
  return true;
}

// Find-or-create a client slot. Called from loop context (NOT the callback),
// inside the critical section. Evicts the stalest slot when full.
static Client* slotFor(const uint8_t* mac, uint32_t now) {
  int freeIdx = -1, stalestIdx = 0; uint32_t stalest = 0xFFFFFFFF;
  for (int i = 0; i < MAX_CLIENTS; i++) {
    if (s_clients[i].used && macEq(s_clients[i].mac, mac)) return &s_clients[i];
    if (!s_clients[i].used && freeIdx < 0) freeIdx = i;
    if (s_clients[i].used && s_clients[i].lastSeenMs < stalest) {
      stalest = s_clients[i].lastSeenMs; stalestIdx = i;
    }
  }
  int idx = (freeIdx >= 0) ? freeIdx : stalestIdx;
  Client& c = s_clients[idx];
  memset(&c, 0, sizeof(c));
  memcpy(c.mac, mac, 6);
  c.randomized = (mac[0] & 0x02) != 0;       // locally-administered = randomized
  c.used = true;
  return &c;
}

static void addSsid(Client* c, const char* ssid) {
  if (!ssid[0]) return;                       // wildcard probe → nothing to leak
  for (int i = 0; i < c->ssidCount; i++)
    if (strncmp(c->ssids[i], ssid, SSID_MAXLEN) == 0) return;  // already have it
  if (c->ssidCount >= MAX_SSIDS) return;
  strncpy(c->ssids[c->ssidCount], ssid, SSID_MAXLEN);
  c->ssids[c->ssidCount][SSID_MAXLEN] = 0;
  c->ssidCount++;
}

// ---- promiscuous RX callback ----------------------------------------------
// Runs in the WiFi task (NOT a hardware ISR), so a normal portMUX critical
// section is correct here and regular (non-IRAM) code is safe to call.
static void rxcb(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t* p = (const wifi_promiscuous_pkt_t*)buf;
  uint16_t flen = p->rx_ctrl.sig_len;
  if (flen < 26) return;                      // too short for hdr + SSID tag header
  const uint8_t* f = p->payload;
  if (f[0] != 0x40) return;                   // FC byte0 0x40 = probe request
  const uint8_t* sa = f + 10;                 // Address 2 = sender (the client)

  // First tagged element should be SSID (tag 0) at offset 24.
  char ssid[SSID_MAXLEN + 1] = {0};
  if (f[24] == 0x00) {
    uint8_t len = f[25];
    if (len > SSID_MAXLEN) len = SSID_MAXLEN;
    if (26 + len > flen) len = (flen > 26) ? (flen - 26) : 0;  // don't read past the frame
    for (uint8_t i = 0; i < len; i++) {
      char ch = (char)f[26 + i];
      ssid[i] = (ch >= 32 && ch < 127) ? ch : '.';
    }
    ssid[len] = 0;
  }

  uint32_t now = millis();
  portENTER_CRITICAL(&s_mux);
  s_probeTotal++;
  Client* c = slotFor(sa, now);
  c->rssi = p->rx_ctrl.rssi;
  c->lastSeenMs = now;
  addSsid(c, ssid);
  portEXIT_CRITICAL(&s_mux);
}

// ---- lifecycle (call these from MadHatter's main loop/switch) --------------
static void enter() {
  portENTER_CRITICAL(&s_mux);
  for (int i = 0; i < MAX_CLIENTS; i++) s_clients[i].used = false;
  s_probeTotal = 0;
  portEXIT_CRITICAL(&s_mux);
  s_scrollTop = 0; s_chanIdx = 0; s_chan = CHANS[0]; s_lastHop = 0;

  WiFi.mode(WIFI_MODE_STA);
  esp_wifi_set_promiscuous(false);
  wifi_promiscuous_filter_t filt;
  filt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;   // management frames only
  esp_wifi_set_promiscuous_filter(&filt);
  esp_wifi_set_promiscuous_rx_cb(&rxcb);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(s_chan, WIFI_SECOND_CHAN_NONE);
  s_active = true;
}

static void exit_() {
  s_active = false;
  esp_wifi_set_promiscuous(false);
  esp_wifi_set_promiscuous_rx_cb(nullptr);
}

// 1 tap = scroll down, 2 taps = scroll up. (3 taps = back is handled by the
// caller, which calls exit_() and returns to the menu.)
static void onTap1() { s_scrollTop++; }
static void onTap2() { if (s_scrollTop > 0) s_scrollTop--; }

static void loop() {
  uint32_t now = millis();
  if (now - s_lastHop >= HOP_MS) {
    s_lastHop = now;
    s_chanIdx = (s_chanIdx + 1) % CHANS_N;
    s_chan = CHANS[s_chanIdx];
    esp_wifi_set_channel(s_chan, WIFI_SECOND_CHAN_NONE);
  }
  // age out stale clients so the list reflects who's actually nearby now
  portENTER_CRITICAL(&s_mux);
  for (int i = 0; i < MAX_CLIENTS; i++)
    if (s_clients[i].used && (now - s_clients[i].lastSeenMs) > CLIENT_TTL_MS)
      s_clients[i].used = false;
  portEXIT_CRITICAL(&s_mux);
}

// ---- OLED draw (128x64). Caller does u8g2.clearBuffer()/sendBuffer(). ------
static void draw(U8G2& u8g2) {
  // collect used slots into a local index list (short lock)
  int order[MAX_CLIENTS], n = 0; uint16_t total;
  portENTER_CRITICAL(&s_mux);
  total = s_probeTotal;
  for (int i = 0; i < MAX_CLIENTS; i++) if (s_clients[i].used) order[n++] = i;
  portEXIT_CRITICAL(&s_mux);

  u8g2.setFont(u8g2_font_5x7_tf);
  char hdr[26];
  snprintf(hdr, sizeof(hdr), "PrivAudit ch%-2d dev:%d", s_chan, n);
  u8g2.drawStr(0, 7, hdr);
  u8g2.drawHLine(0, 9, 128);

  if (n == 0) {
    u8g2.drawStr(0, 24, "Listening for probes...");
    u8g2.drawStr(0, 34, "Toggle your phone WiFi");
    u8g2.drawStr(0, 44, "off/on to make it probe.");
    return;
  }

  if (s_scrollTop > n - 1) s_scrollTop = n - 1;
  int y = 19;
  for (int row = s_scrollTop; row < n && y <= 64; row++) {
    Client& c = s_clients[order[row]];
    char line[34];
    // MAC tail + randomized flag + rssi, then leaked SSIDs on the next line
    snprintf(line, sizeof(line), "%02X:%02X %s %ddBm",
             c.mac[4], c.mac[5], c.randomized ? "rnd" : "REAL", c.rssi);
    u8g2.drawStr(0, y, line); y += 8;
    if (c.ssidCount == 0) {
      u8g2.drawStr(6, y, "(broadcast only)"); y += 9;
    } else {
      char leak[40] = {0};
      for (int i = 0; i < c.ssidCount; i++) {
        strncat(leak, c.ssids[i], sizeof(leak) - strlen(leak) - 2);
        if (i < c.ssidCount - 1) strncat(leak, ",", 2);
      }
      u8g2.drawStr(6, y, leak); y += 9;
    }
  }
  // footer hint
  if (y <= 64) u8g2.drawStr(0, 64, "1=dn 2=up 3=back");
}

} // namespace PrivacyAudit
