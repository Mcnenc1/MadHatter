<div align="center">

# 🎩 MadHatter

### The first purpose-built Wi-Fi red-team firmware for the Heltec WiFi LoRa 32 **V4**

*Scan · Sniff · PCAP · Deauth · Beacon Spam · Handshake/PMKID capture — all from a single button and a 0.96" OLED.*

![Platform](https://img.shields.io/badge/platform-ESP32--S3-informational)
![Board](https://img.shields.io/badge/board-Heltec%20WiFi%20LoRa%2032%20V4-orange)
![Framework](https://img.shields.io/badge/framework-Arduino-00979D)
![Language](https://img.shields.io/badge/language-C%2B%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-working-success)

</div>

---

## 📸 Demo

<div align="center">

| Boot splash | Title card | Handshake captured |
|:---:|:---:|:---:|
| ![MadHatter bunny splash](docs/bunny.jpg) | ![MadHatter title](docs/title.jpg) | ![Handshake SAVED screen](docs/handshake.jpg) |
| Clean pixel bunny hops in | Centered title | 4-way handshake (`M:1234`) auto-saved |

</div>

> Captured a complete WPA2 4-way handshake on a test network — deauth → forced reconnect → capture → auto-save — then cracked offline. Entirely on-device, on firmware built from scratch.

---

## Why this exists

The Heltec WiFi LoRa 32 **V4** is a 2025 ESP32-S3 board that the usual ESP32 pentest firmwares (Marauder, Bruce) don't properly support — no board target, and a single on-board button where tools like the T-Deck expect a keyboard. So I built one from scratch: a complete offensive-Wi-Fi toolkit that drives the entire UI off the lone **PROG** button and the tiny onboard OLED.

> ⚠️ **Authorized use only.** Deauthentication and beacon flooding are disruptive and illegal against networks, devices, or airspace you don't own or have explicit permission to test. This is a lab and education tool. You are responsible for how you use it.

---

## Features

| | Mode | What it does |
|---|---|---|
| 📡 | **Scan APs** | Lists nearby access points with channel + hidden-SSID detection |
| 👃 | **Sniff + PCAP** | Promiscuous 802.11 capture across all channels → real `.pcap` (LINKTYPE 105) on internal flash |
| 🤝 | **Handshake / PMKID** | Locks to a target, auto-deauths to force reconnects, captures the 4-way handshake, auto-stops on success |
| 💥 | **Deauth** | Targeted broadcast deauthentication of a selected AP |
| 📢 | **Beacon Spam** | Floods fake SSIDs across channels 1/6/11 |
| ⬇️ | **Download** | Spins up a Wi-Fi AP + web page to pull captures to your phone |
| 🗑️ | **Wipe PCAPs** | Clears flash from the device or the web UI |

Plus an 8-bit **top-hat-and-bunny** boot animation, because why not. 🐇

---

## One-button controls

Everything is driven by gestures on the single **PROG** button:

| Gesture | Action |
|---|---|
| **1 tap** | Down / next |
| **2 taps** | Up / previous |
| **3 taps** | Back / cancel |
| **Hold** | Select / confirm |

A custom non-blocking gesture engine (`ButtonGestures.h`) debounces and classifies taps vs. holds, so a single GPIO becomes a full navigation system.

---

## Hardware

- **Board:** Heltec WiFi LoRa 32 **V4** (ESP32-S3R2, 16 MB flash, 2 MB PSRAM)
- **Display:** onboard 0.96" SSD1306 OLED (128×64, I²C, Vext-gated)
- **Input:** onboard PROG button (GPIO0)
- **Status LED:** onboard white LED (GPIO35)

### Status LED meanings
| LED | Meaning |
|---|---|
| Slow heartbeat | Idle / menu |
| Flicker | Sniffing (pulses with captured traffic) |
| Quick flash | Handshake / PMKID frame grabbed |
| Fast blink | Transmitting (deauth / beacon spam) |
| Solid | Download AP is live |

---

## Build & flash (Arduino IDE)

1. **Boards:** install **Heltec ESP32 Series Dev-Boards** *and* **esp32 by Espressif** via Boards Manager.
2. **Library:** install **U8g2** (by oliver) via Library Manager.
3. Put `HeltecV4_RedTeam.ino` and `ButtonGestures.h` in a folder named `HeltecV4_RedTeam`.
4. **Board settings:** `Heltec WiFi LoRa 32(V4)` · USB CDC On Boot: **Enabled** · Flash Size: **16MB** · PSRAM: **enabled**.
5. **Upload:** hold **PROG**, tap **RST**, release **PROG**, then hit Upload.

---

## The core-3.x injection patch

Modern ESP32 Arduino cores (3.x / IDF 5.x) block forged 802.11 frames via a strong symbol, `ieee80211_raw_frame_sanity_check`, inside the precompiled `libnet80211.a`. You **can't** override it from the sketch — the linker throws `multiple definition`.

The fix is to patch the library's own function so it returns "OK" for every frame:

- The function is in `ieee80211_output.o`, uses the **windowed ABI** (`entry … retw.n`).
- Patch keeps the `entry` instruction (ABI intact) and replaces the body with `movi.n a2, 0 ; retw.n` — an immediate `return 0`.

```
entry  a1, 0x40      ; keep stack-frame setup
movi.n a2, 0         ; return 0 = "frame OK"
retw.n               ; windowed return
```

This is an in-place, same-length byte patch (verified by disassembly), so every ELF offset and the archive symbol table stay valid. **Scan / sniff / PCAP / passive handshake capture work without it** — the patch only unlocks active injection (deauth + beacon + auto-handshake). Back up the stock lib first; a core update reinstalls it.

---

## Usage: capture a handshake

1. **Scan APs** → find your target AP.
2. **Handshake / PMKID** → select it. MadHatter locks to its channel, pulses deauth to force a reconnect, and captures the 4-way handshake — stopping automatically once it has it (`GOT IT!`).
3. **Download** → join Wi-Fi `MadHatter` / `madhatter`, open `http://192.168.4.1`, grab the `hs_*.pcap`.
4. Crack offline (your own network):
   ```bash
   hcxpcapngtool capture.pcap -o hash.hc22000
   hashcat -m 22000 hash.hc22000 wordlist.txt
   ```

---

## Roadmap

- [ ] PMKID-only clientless mode polish
- [ ] On-device signal-strength meter in scan
- [ ] Evil-portal / captive portal module
- [ ] SD card support (if an expansion adds a slot)
- [ ] Config saved to flash (channels, timings)

---

## Credits

Built from scratch for the Heltec WiFi LoRa 32 V4. The core-3.x sanity-check bypass technique is well documented in the ESP32 security community. Uses the [U8g2](https://github.com/olikraus/u8g2) display library.

## License

MIT — see [LICENSE](LICENSE).
