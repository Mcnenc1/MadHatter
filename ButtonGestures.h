// ButtonGestures.h  — single-button gesture driver + shared app types
// for the Heltec V4 PROG button (GPIO0).
// Emits one event per completed gesture: 1 tap / 2 taps / 3 taps / short hold.
// Non-blocking: call poll() once per loop().
#pragma once
#include <Arduino.h>

enum ButtonEvent : uint8_t { BTN_NONE = 0, BTN_TAP1, BTN_TAP2, BTN_TAP3, BTN_HOLD };

// ---- Shared app types -------------------------------------------------------
// These live here (not in the .ino) so Arduino's auto-generated prototypes,
// which get hoisted to the top of the sketch, can always see them.
enum Screen  : uint8_t { MENU, SCAN, SNIFF, HS_PICK, HANDSHAKE, PICK_DEAUTH, DEAUTH, BEACONSPAM, PRIVACY, GUARD, DOWNLOAD, WIPE, ABOUT };
enum CapMode : uint8_t { CAP_RAW, CAP_HS };
struct ApInfo  { String ssid; uint8_t bssid[6]; int32_t rssi; uint8_t ch; };
struct PktItem { uint8_t* data; uint16_t len; uint32_t sec, usec; };

// ---- Single-button gesture driver ------------------------------------------
class ButtonGestures {
public:
  explicit ButtonGestures(uint8_t pin, bool activeLow = true)
    : _pin(pin), _activeLow(activeLow) {}

  void begin() {
    pinMode(_pin, _activeLow ? INPUT_PULLUP : INPUT_PULLDOWN);
    _lastLevel = pressed();
    _lastChangeMs = millis();
  }

  ButtonEvent poll() {
    const uint32_t now = millis();
    bool level = pressed();

    if (level != _lastLevel && (now - _lastChangeMs) >= DEBOUNCE_MS) {
      _lastChangeMs = now;
      _lastLevel = level;
      if (level) { _pressStartMs = now; _holdFired = false; }  // pressed
      else if (!_holdFired) { _tapCount++; _lastTapMs = now; }  // released
    }

    if (level && !_holdFired && (now - _pressStartMs) >= HOLD_MS) {
      _holdFired = true; _tapCount = 0; return BTN_HOLD;
    }

    if (_tapCount > 0 && !level && (now - _lastTapMs) >= TAP_GAP_MS) {
      uint8_t n = _tapCount; _tapCount = 0;
      return (n == 1) ? BTN_TAP1 : (n == 2) ? BTN_TAP2 : BTN_TAP3;
    }
    return BTN_NONE;
  }

private:
  bool pressed() { int r = digitalRead(_pin); return _activeLow ? (r == LOW) : (r == HIGH); }
  const uint8_t _pin;
  const bool _activeLow;
  static const uint32_t DEBOUNCE_MS = 30, TAP_GAP_MS = 280, HOLD_MS = 550;
  bool _lastLevel = false, _holdFired = false;
  uint32_t _lastChangeMs = 0, _pressStartMs = 0, _lastTapMs = 0;
  uint8_t _tapCount = 0;
};
