// Guardian.h  —  MadHatter "Guardian" watchdog (blue-team, RX-only)
// ---------------------------------------------------------------------------
// Carry MadHatter into a coffee shop, hit Guardian, and it continuously sweeps
// 2.4 GHz watching for someone attacking the airspace around you. It passively
// classifies the Wi-Fi attacks that are actually detectable over the air and
// logs each offender. It transmits NOTHING.
//
// WHAT IT DETECTS (and how, honestly):
//   * Deauth / disassoc flood ... counts 0xC0/0xA0 frames in a sliding window;
//                                 over threshold => ALERT + the transmitter MAC.
//   * Evil portal / open twin .. an OPEN AP advertising an SSID we've also seen
//                                 ENCRYPTED (the evil-twin lure). Plain "same
//                                 SSID on another BSSID" is NOT flagged — that's
//                                 just mesh/extenders/multi-AP, not an attack.
//   * Karma / MANA ............. one BSSID answering/advertising many different
//                                 SSIDs (a rogue AP that "is" every network).
//
// WHAT IT CANNOT DO — and why (don't let any tool tell you otherwise):
//   * "Trace the attacker's origin IP." Deauth, karma and evil-twin attacks are
//     802.11 *management* frames. They carry MAC addresses, NOT IP addresses —
//     there is no IP in the frame to trace. The honest equivalents, which this
//     module gives you, are: the attacker's MAC (+ vendor via OUI if it isn't
//     randomized), the channel, and a live RSSI meter so you can physically
//     walk toward the source (fox-hunt). That's how you actually "find" them.
//   * Detect passive sniffing. A device in monitor mode transmits nothing, so
//     it is physically undetectable. Anyone claiming to spot a passive sniffer
//     is guessing. (An *active* attacker who deauths or runs karma shows up
//     loud and clear — those are the ones worth catching.)
//   * See IP-layer MITM (ARP spoof, rogue DHCP). That lives at layer 3 and is
//     only visible once you're joined to the network inspecting ARP/DHCP — not
//     from a roaming passive monitor. Out of scope here by design.
//
// Drop-in module, same shape as PrivacyAudit.h: enter()/loop()/draw()/exit_()
// plus onTap1/2 and onHold for the fox-hunt detail view.
#pragma once
#include <Arduino.h>
#include <U8g2lib.h>
#include <WiFi.h>
#include "esp_wifi.h"

namespace Guardian {

// ---- tunables --------------------------------------------------------------
static const uint8_t  MAX_APS        = 40;   // AP table for twin/karma logic
static const uint8_t  SSIDS_PER_AP   = 5;    // distinct SSIDs tracked per BSSID (karma)
static const uint8_t  MAX_ALERTS     = 16;   // rolling alert log
static const uint8_t  SSID_MAXLEN    = 20;
static const uint32_t HOP_MS         = 180;  // channel sweep dwell (ms per channel)
static const uint32_t DEAUTH_WIN_MS  = 3000; // per-channel flood window
static const uint16_t DEAUTH_THRESH  = 8;    // deauth+disassoc on ONE channel in window => flood
static const uint32_t DEAUTH_COOLDOWN= 30000;// after alerting a channel, suppress re-alerts this long
static const uint8_t  KARMA_SSIDS    = 4;    // distinct SSIDs from one BSSID => karma
static const uint32_t ALERT_FOLD_MS  = 8000; // fold repeats of same type+MAC within this (non-deauth)

enum AlertType : uint8_t { AL_DEAUTH, AL_EVILTWIN, AL_KARMA, AL_OPENTWIN };
static const char* AL_NAME[] = { "DEAUTH FLOOD", "EVIL TWIN", "KARMA AP", "OPEN TWIN" };

struct Ap {
  char     ssid[SSID_MAXLEN + 1];
  uint8_t  bssid[6];
  bool     enc;
  uint8_t  ch;
  int8_t   rssi;
  char     ssids[SSIDS_PER_AP][SSID_MAXLEN + 1];  // for karma: SSIDs this BSSID advertised
  uint8_t  ssidCount;
  uint32_t lastSeen;
  bool     used;
};

struct Alert {
  uint8_t  type;
  uint8_t  mac[6];          // offender (transmitter for deauth; BSSID for twin/karma)
  char     ssid[SSID_MAXLEN + 1];
  int8_t   rssi;            // live — refreshed every time we hear this MAC
  uint8_t  ch;
  uint32_t count;
  uint32_t firstMs, lastMs;
  bool     used;
};

static Ap       s_aps[MAX_APS];
static Alert    s_alerts[MAX_ALERTS];
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

// Per-channel deauth tracking. A flood is thousands of frames, so we DON'T
// alert per frame: each channel counts frames in a short window, fires ONE
// alert when it first crosses the threshold, then goes quiet for DEAUTH_COOLDOWN
// even while the flood rages on. One attack on channels 1/6/11 => at most 3
// alerts, one per channel — not thousands.
struct DeauthCh {
  uint16_t count;      // frames in the current window
  uint32_t winStart;
  uint32_t lastAlertMs;
  uint8_t  tx[6];      // most recent transmitter (usually the spoofed BSSID)
  int8_t   rssi;
  volatile bool pending;
};
static DeauthCh s_dch[14] = {};          // index by channel 1..13; [0] = off-band catch-all
static volatile uint32_t s_deauthTotal = 0;   // lifetime counter, display only

static uint8_t  s_chanIdx = 0, s_chan = 1;
static uint32_t s_lastHop = 0;
static int      s_sel = 0, s_top = 0;
static bool     s_hunt = false;     // detail / fox-hunt view for the selected alert
static volatile uint32_t s_ledFlashUntil = 0;

static const uint8_t CHANS[] = {1, 6, 11, 2, 7, 3, 8, 4, 9, 5, 10, 13};
static const uint8_t CHANS_N = sizeof(CHANS) / sizeof(CHANS[0]);

// ---- tiny OUI → vendor table (first 3 MAC bytes). Expand freely. ----------
// Most attack tools use randomized/locally-administered MACs (flagged "rnd"),
// so a vendor hit here usually means a careless attacker or a real device.
struct Oui { uint8_t p[3]; const char* name; };
static const Oui OUIS[] = {
  {{0x00,0xC0,0xCA}, "Alfa"},     {{0x00,0x13,0x37}, "spoof!"},
  {{0xDC,0xA6,0x32}, "RaspPi"},   {{0xB8,0x27,0xEB}, "RaspPi"},
  {{0xE4,0x5F,0x01}, "RaspPi"},   {{0x24,0x6F,0x28}, "Espressif"},
  {{0x7C,0xDF,0xA1}, "Espressif"},{{0xA0,0x20,0xA6}, "Espressif"},
  {{0x00,0x11,0x22}, "generic"},  {{0xF4,0xF2,0x6D}, "TP-Link"},
};
static const char* vendorOf(const uint8_t* mac) {
  if (mac[0] & 0x02) return "rnd";                      // locally-administered = randomized
  for (auto& o : OUIS) if (o.p[0]==mac[0] && o.p[1]==mac[1] && o.p[2]==mac[2]) return o.name;
  return "?";
}

static inline bool macEq(const uint8_t* a, const uint8_t* b) {
  for (int i=0;i<6;i++) if (a[i]!=b[i]) return false; return true;
}

// Raise or fold an alert (called under the lock).
static void raise(uint8_t type, const uint8_t* mac, const char* ssid, uint8_t ch, int8_t rssi) {
  uint32_t now = millis();
  for (int i=0;i<MAX_ALERTS;i++) {                      // fold into an existing entry
    Alert& a = s_alerts[i];
    if (!a.used) continue;
    // Deauth folds by CHANNEL for the life of the entry (one row per channel);
    // other alert types fold by type+MAC within a short window.
    bool same = (type == AL_DEAUTH)
                ? (a.type == AL_DEAUTH && a.ch == ch)
                : (a.type == type && macEq(a.mac, mac) && (now - a.lastMs) < ALERT_FOLD_MS);
    if (same) {
      a.count++; a.lastMs = now; a.rssi = rssi; a.ch = ch;
      if (mac) memcpy(a.mac, mac, 6);
      return;
    }
  }
  int idx=-1; uint32_t oldest=0xFFFFFFFF;               // else take a free/oldest slot
  for (int i=0;i<MAX_ALERTS;i++){ if(!s_alerts[i].used){idx=i;break;} if(s_alerts[i].lastMs<oldest){oldest=s_alerts[i].lastMs;idx=i;} }
  Alert& a = s_alerts[idx];
  memset(&a,0,sizeof(a));
  a.type=type; memcpy(a.mac,mac,6); a.ch=ch; a.rssi=rssi;
  if (ssid){ strncpy(a.ssid,ssid,SSID_MAXLEN); a.ssid[SSID_MAXLEN]=0; }
  a.count=1; a.firstMs=a.lastMs=now; a.used=true;
  s_ledFlashUntil = now + 400;
}

// AP upsert + evil-twin / open-twin / karma checks (called under the lock).
static void seeAp(const char* ssid, const uint8_t* bssid, bool enc, uint8_t ch, int8_t rssi) {
  uint32_t now = millis();
  // Rogue-AP check. Plain "same SSID on a different BSSID" is NORMAL — that's
  // every mesh, range extender and multi-AP network (eero/Orbi/office WiFi all
  // share one SSID across many BSSIDs) — so we deliberately do NOT flag it.
  // We only flag the genuinely suspicious case: an OPEN (unencrypted) AP
  // advertising an SSID we've also seen ENCRYPTED — the classic evil-portal /
  // evil-twin lure. (Rare false positive: a venue that runs a legit open guest
  // network under the same name as its secured one.)
  if (ssid && ssid[0] && !enc) {                       // only when THIS AP is open
    for (int i=0;i<MAX_APS;i++){
      Ap& o=s_aps[i];
      if (o.used && o.enc && !macEq(o.bssid,bssid) && strncmp(o.ssid,ssid,SSID_MAXLEN)==0) {
        raise(AL_OPENTWIN, bssid, ssid, ch, rssi);     // open clone of a secured SSID = this AP
        break;
      }
    }
  }
  // find/create this BSSID
  int idx=-1; uint32_t oldest=0xFFFFFFFF;
  for (int i=0;i<MAX_APS;i++){
    if (s_aps[i].used && macEq(s_aps[i].bssid,bssid)){ idx=i; break; }
    if (!s_aps[i].used && idx<0) idx=i;
    if (s_aps[i].used && s_aps[i].lastSeen<oldest){ oldest=s_aps[i].lastSeen; if(idx<0)idx=i; }
  }
  if (idx<0) idx=0;
  Ap& ap=s_aps[idx];
  if (!ap.used || !macEq(ap.bssid,bssid)) {            // new slot
    memset(&ap,0,sizeof(ap)); memcpy(ap.bssid,bssid,6); ap.used=true;
  }
  if (ssid){ strncpy(ap.ssid,ssid,SSID_MAXLEN); ap.ssid[SSID_MAXLEN]=0; }
  ap.enc=enc; ap.ch=ch; ap.rssi=rssi; ap.lastSeen=now;
  // karma: track distinct SSIDs this one BSSID advertises
  if (ssid && ssid[0]) {
    bool known=false;
    for (int i=0;i<ap.ssidCount;i++) if (strncmp(ap.ssids[i],ssid,SSID_MAXLEN)==0){known=true;break;}
    if (!known && ap.ssidCount<SSIDS_PER_AP){ strncpy(ap.ssids[ap.ssidCount],ssid,SSID_MAXLEN); ap.ssids[ap.ssidCount][SSID_MAXLEN]=0; ap.ssidCount++; }
    if (ap.ssidCount>=KARMA_SSIDS) raise(AL_KARMA, bssid, ssid, ch, rssi);
  }
}

// If an alert's offender MAC is on-air right now, keep its RSSI live (fox-hunt).
static void refreshRssi(const uint8_t* mac, uint8_t ch, int8_t rssi) {
  for (int i=0;i<MAX_ALERTS;i++){
    Alert& a=s_alerts[i];
    if (a.used && macEq(a.mac,mac)){ a.rssi=rssi; a.ch=ch; a.lastMs=millis(); }
  }
}

// ---- promiscuous RX callback (WiFi task context) --------------------------
static void rxcb(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t* p = (const wifi_promiscuous_pkt_t*)buf;
  uint16_t len = p->rx_ctrl.sig_len;
  if (len < 24) return;                                  // shorter than an 802.11 mgmt header
  const uint8_t* f = p->payload;
  uint8_t fc = f[0];
  int8_t rssi = p->rx_ctrl.rssi;
  uint8_t ch  = p->rx_ctrl.channel;
  const uint8_t* a2 = f + 10;   // transmitter
  const uint8_t* a3 = f + 16;   // BSSID
  uint32_t now = millis();

  portENTER_CRITICAL(&s_mux);
  refreshRssi(a2, ch, rssi);

  if (fc == 0xC0 || fc == 0xA0) {                        // deauth / disassoc
    uint8_t ci = (ch >= 1 && ch <= 13) ? ch : 0;
    DeauthCh& d = s_dch[ci];
    if (now - d.winStart > DEAUTH_WIN_MS) { d.winStart = now; d.count = 0; }  // reset window
    d.count++; s_deauthTotal++;
    memcpy(d.tx, a2, 6); d.rssi = rssi;
    // Fire ONE pending alert per channel when it first trips, then stay quiet
    // for the cooldown no matter how many thousands more frames arrive.
    if (d.count >= DEAUTH_THRESH && (now - d.lastAlertMs) > DEAUTH_COOLDOWN) {
      d.lastAlertMs = now;
      d.pending = true;                                  // promoted in loop()
    }
  }
  else if ((fc == 0x80 || fc == 0x50) && len >= 38) {    // beacon / probe response
    // SSID = tag 0 at offset 36 (24 hdr + 12 fixed); capability at offset 34.
    char ssid[SSID_MAXLEN + 1] = {0};
    if (f[36] == 0x00) {
      uint8_t sl = f[37];
      if (sl > SSID_MAXLEN) sl = SSID_MAXLEN;
      if (38 + sl > len) sl = (len > 38) ? (len - 38) : 0; // don't read past the frame
      for (uint8_t i=0;i<sl;i++){ char c=(char)f[38+i]; ssid[i]=(c>=32&&c<127)?c:'.'; }
      ssid[sl]=0;
    }
    bool enc = (f[34] & 0x10) != 0;                      // privacy bit in capability info
    seeAp(ssid, a3, enc, ch, rssi);
  }
  portEXIT_CRITICAL(&s_mux);
}

// ---- lifecycle -------------------------------------------------------------
static void enter() {
  portENTER_CRITICAL(&s_mux);
  for (int i=0;i<MAX_APS;i++)   s_aps[i].used=false;
  for (int i=0;i<MAX_ALERTS;i++) s_alerts[i].used=false;
  memset(s_dch, 0, sizeof(s_dch));
  s_deauthTotal = 0;
  portEXIT_CRITICAL(&s_mux);
  s_sel=s_top=0; s_hunt=false; s_chanIdx=0; s_chan=CHANS[0]; s_lastHop=0;

  WiFi.mode(WIFI_MODE_STA);
  esp_wifi_set_promiscuous(false);
  wifi_promiscuous_filter_t filt; filt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
  esp_wifi_set_promiscuous_filter(&filt);
  esp_wifi_set_promiscuous_rx_cb(&rxcb);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(s_chan, WIFI_SECOND_CHAN_NONE);
}

static void exit_() {
  esp_wifi_set_promiscuous(false);
  esp_wifi_set_promiscuous_rx_cb(nullptr);
}

static int alertCount() { int n=0; for(int i=0;i<MAX_ALERTS;i++) if(s_alerts[i].used) n++; return n; }

static void loop() {
  uint32_t now = millis();
  // promote any pending per-channel deauth-flood alerts (kept out of the
  // callback to stay light). One per channel, deduped in raise().
  for (int ci = 0; ci <= 13; ci++) {
    if (s_dch[ci].pending) {
      portENTER_CRITICAL(&s_mux);
      s_dch[ci].pending = false;
      raise(AL_DEAUTH, s_dch[ci].tx, nullptr, ci, s_dch[ci].rssi);
      portEXIT_CRITICAL(&s_mux);
    }
  }
  // don't channel-hop while fox-hunting: park on the target's channel for a
  // steady RSSI reading as you move.
  if (!s_hunt && now - s_lastHop >= HOP_MS) {
    s_lastHop = now;
    s_chanIdx = (s_chanIdx + 1) % CHANS_N;
    s_chan = CHANS[s_chanIdx];
    esp_wifi_set_channel(s_chan, WIFI_SECOND_CHAN_NONE);
  }
}

// ---- input -----------------------------------------------------------------
static void onTap1() { if (!s_hunt) s_sel++; }                 // down
static void onTap2() { if (!s_hunt && s_sel>0) s_sel--; }      // up
// hold: enter fox-hunt on the selected alert (locks to its channel).
static void onHold() {
  int n = alertCount(); if (!n) return;
  if (!s_hunt) {
    s_hunt = true;
    // lock to the selected alert's channel for direction finding
    portENTER_CRITICAL(&s_mux);
    int seen=0; for(int i=0;i<MAX_ALERTS;i++){ if(s_alerts[i].used){ if(seen==s_sel){ s_chan=s_alerts[i].ch?s_alerts[i].ch:s_chan; break;} seen++; } }
    portEXIT_CRITICAL(&s_mux);
    esp_wifi_set_channel(s_chan, WIFI_SECOND_CHAN_NONE);
  }
}
// returns true if it consumed the "back" (exited hunt view); false => caller exits module
static bool onTap3() { if (s_hunt){ s_hunt=false; return true; } return false; }

// ---- draw ------------------------------------------------------------------
static void draw(U8G2& u8g2) {
  u8g2.setFont(u8g2_font_5x7_tf);
  uint32_t now = millis();

  if (s_hunt) {                                          // ---- fox-hunt detail ----
    Alert a; bool have=false; int seen=0;
    portENTER_CRITICAL(&s_mux);
    for(int i=0;i<MAX_ALERTS;i++){ if(s_alerts[i].used){ if(seen==s_sel){ a=s_alerts[i]; have=true; break;} seen++; } }
    portEXIT_CRITICAL(&s_mux);
    if (!have){ s_hunt=false; return; }
    char l[28];
    snprintf(l,sizeof(l),"HUNT: %s", AL_NAME[a.type]); u8g2.drawStr(0,7,l);
    snprintf(l,sizeof(l),"%02X:%02X:%02X:%02X:%02X:%02X", a.mac[0],a.mac[1],a.mac[2],a.mac[3],a.mac[4],a.mac[5]);
    u8g2.drawStr(0,16,l);
    snprintf(l,sizeof(l),"vendor:%s ch:%d", vendorOf(a.mac), a.ch); u8g2.drawStr(0,25,l);
    // RSSI bar — walk around; longer bar = closer to the source
    int r = a.rssi; if (r<-100) r=-100; if (r>-20) r=-20;
    int w = map(r, -100, -20, 2, 126);
    u8g2.drawFrame(0,32,128,12); u8g2.drawBox(1,33,w,10);
    snprintf(l,sizeof(l),"%d dBm  %s", a.rssi, (now-a.lastMs<1500)?"LIVE":"stale"); u8g2.drawStr(0,54,l);
    u8g2.drawStr(0,63,"walk to grow bar  3=back");
    return;
  }

  // ---- alert list ----
  int n; char hdr[26];
  portENTER_CRITICAL(&s_mux);
  n = 0; for(int i=0;i<MAX_ALERTS;i++) if(s_alerts[i].used) n++;
  uint32_t dtot = s_deauthTotal;
  portEXIT_CRITICAL(&s_mux);

  snprintf(hdr,sizeof(hdr),"GUARDIAN ch%-2d", s_chan); u8g2.drawStr(0,7,hdr);
  if (n==0) {
    u8g2.drawStr(84,7,"CLEAR");
    u8g2.drawHLine(0,9,128);
    u8g2.drawStr(0,22,"Watching the air...");
    u8g2.drawStr(0,32,"No attacks seen yet.");
    char d[26]; snprintf(d,sizeof(d),"deauth frames: %lu", (unsigned long)dtot); u8g2.drawStr(0,46,d);
    u8g2.drawStr(0,63,"RX-only. 3=back");
    return;
  }
  char cnt[8]; snprintf(cnt,sizeof(cnt),"!%d", n); u8g2.drawStr(104,7,cnt);
  u8g2.drawHLine(0,9,128);

  if (s_sel > n-1) s_sel = n-1;
  if (s_sel < s_top) s_top = s_sel;
  if (s_sel >= s_top + 5) s_top = s_sel - 4;

  // snapshot the visible rows under the lock, then render outside it so the
  // RX callback (which takes the same lock) isn't blocked during draw.
  Alert vis[5]; int visN=0, selRow=-1;
  portENTER_CRITICAL(&s_mux);
  int seen=0;
  for (int i=0;i<MAX_ALERTS && visN<5; i++){
    if (!s_alerts[i].used) continue;
    if (seen < s_top){ seen++; continue; }
    if (seen == s_sel) selRow = visN;
    vis[visN++] = s_alerts[i];
    seen++;
  }
  portEXIT_CRITICAL(&s_mux);

  for (int row=0; row<visN; row++){
    Alert& a=vis[row];
    int y = 18 + row*9;
    if (row == selRow) { u8g2.drawBox(0,y-7,128,9); u8g2.setDrawColor(0); }
    char l[30];
    snprintf(l,sizeof(l),"%-11.11s %02X%02X x%lu", AL_NAME[a.type], a.mac[4],a.mac[5],(unsigned long)a.count);
    u8g2.drawStr(1,y,l);
    if (row == selRow) u8g2.setDrawColor(1);
  }
  u8g2.drawStr(0,63,"hold=hunt 1/2=scroll 3=x");
}

// LED: fast blink briefly when a fresh alert fires, else slow RX flicker.
static bool ledOn() {
  uint32_t now = millis();
  if (now < s_ledFlashUntil) return (now % 120) < 60;
  return (now % 1500) < 40;
}

} // namespace Guardian
