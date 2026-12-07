// PowerOff.h  —  MadHatter "Power Off / Hibernate" helper
// ---------------------------------------------------------------------------
// The Heltec V4 has no software "hard off" — but ESP32-S3 deep sleep is the
// functional equivalent: the CPU, radio and RAM are powered down and the board
// draws only a few microamps (your LiPo lasts weeks instead of hours). We wake
// on the PROG button, so one press turns MadHatter back on into a fresh boot.
//
// GPIO0 (PROG) is an RTC-capable pin on the S3, so ext0 wake works. The button
// is active-low (pressed = LOW), so we wake on level 0.
//
// Usage: add a "Power Off" item to your menu; when it's selected (Hold), call
// PowerOff::sleep(u8g2). It shows a goodbye splash, cuts the OLED, and sleeps.
#pragma once
#include <Arduino.h>
#include <U8g2lib.h>
#include <WiFi.h>
#include "esp_wifi.h"
#include "esp_sleep.h"
#include "driver/rtc_io.h"

#ifndef PIN_BTN
  #define PIN_BTN 0           // PROG button (matches the main sketch)
#endif
#ifndef PIN_VEXT
  #define PIN_VEXT 36         // Vext control — gates OLED power on the V4
#endif
#ifndef PIN_LED
  #define PIN_LED 35          // onboard white LED
#endif

namespace PowerOff {

static void sleep(U8G2& u8g2) {
  // 1) goodbye splash so it's clear the device chose to sleep, not crash
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.drawStr(16, 26, "MadHatter");
  u8g2.drawStr(10, 40, "going dark...");
  u8g2.setFont(u8g2_font_5x7_tf);
  u8g2.drawStr(4, 58, "press PROG to wake");
  u8g2.sendBuffer();
  delay(1200);

  // 2) tidy shutdown of the loud stuff
  esp_wifi_set_promiscuous(false);
  WiFi.mode(WIFI_OFF);
  digitalWrite(PIN_LED, LOW);

  // 3) blank + power down the OLED (Vext high-side), release the display
  u8g2.setPowerSave(1);
#ifdef PIN_VEXT
  pinMode(PIN_VEXT, OUTPUT);
  digitalWrite(PIN_VEXT, HIGH);   // Vext OFF on Heltec (active-low enable)
#endif

  // 4) arm wake-on-PROG and drop into deep sleep (~uA draw)
  rtc_gpio_pullup_en((gpio_num_t)PIN_BTN);          // keep the line high until pressed
  rtc_gpio_pulldown_dis((gpio_num_t)PIN_BTN);
  esp_sleep_enable_ext0_wakeup((gpio_num_t)PIN_BTN, 0); // 0 = wake when pulled LOW
  esp_deep_sleep_start();
  // execution never returns; the next PROG press is a cold boot into setup()
}

} // namespace PowerOff
