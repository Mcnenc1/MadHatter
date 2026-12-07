<div align="center">

# 🎩 MadHatter

### The first purpose-built Wi-Fi red-team firmware for the Heltec WiFi LoRa 32 **V4**

*Scan · Sniff · PCAP · Deauth · Beacon Spam · Handshake/PMKID capture · Privacy Audit — all from a single button and a 0.96" OLED.*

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
| 🤝 | **Handshake / PMKID** | Locks to a target, runs a clientless association attack to solicit the PMKID *and* deauths to force a 4-way handshake, auto-stops on success |
| 💥 | **Deauth** | Targeted broadcast deauthentication of a selected AP |
| 📢 | **Beacon Spam** | Floods fake SSIDs across channels 1/6/11 |
| 🕵️ | **Privacy Audit** | **RX-only.** Listens for probe requests and shows what nearby devices (including yours) leak — the saved-network names in their Preferred Network List, plus whether each MAC is randomized |
| 🛡️ | **Guardian** | **RX-only WIDS.** Continuously sweeps for active attacks on the airspace — deauth/disassoc floods, open-twin (evil-portal) APs, karma/MANA rogue APs — logs each offender's MAC + vendor + channel, and gives a live RSSI "fox-hunt" meter to physically locate the source. Plain multi-AP/mesh networks are *not* flagged |
| ⬇️ | **Download** | Spins up a Wi-Fi AP + web page to pull captures to your phone |
| 🗑️ | **Wipe PCAPs** | Clears flash from the device or the web UI |
| 🌙 | **Power Off** | Deep-sleep/hibernate (~µA draw); wakes on a PROG press into a fresh boot |

Plus an 8-bit **top-hat-and-bunny** boot animation, because why not. 🐇

> **2.4 GHz only.** The ESP32-S3 radio has no 5 GHz. APs and phone hotspots broadcasting on 5 GHz are invisible to every mode here. If your hotspot won't appear, force it to 2.4 GHz (iPhone: *Maximize Compatibility* ON; Android: *AP Band → 2.4 GHz*).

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
| Flicker | Sniffing / privacy audit / guarding (pulses with RX) |
| Quick flash | Handshake / PMKID frame grabbed |
| Fast blink | Transmitting (deauth / beacon spam) **or** Guardian alert firing |
| Solid | Download AP is live |

---

## Build & flash (Arduino IDE)

1. **Boards:** install **Heltec ESP32 Series Dev-Boards** *and* **esp32 by Espressif** via Boards Manager.
2. **Library:** install **U8g2** (by oliver) via Library Manager.
3. Put `HeltecV4_RedTeam.ino`, `ButtonGestures.h`, `PrivacyAudit.h`, `PowerOff.h` and `Guardian.h` in a folder named `HeltecV4_RedTeam`.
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
2. **Handshake / PMKID** → select it. MadHatter locks to its channel and runs two paths at once: a **clientless association attack** (it associates to the AP itself to solicit the PMKID in EAPOL M1 — no client needed) and a **deauth pulse** to force any real client into a fresh 4-way handshake. It stops automatically once it has a crackable set (`GOT IT!`). *Both paths are injection-gated — see the core-3.x patch above. Clientless PMKID success is AP-dependent; many home APs omit the PMKID, in which case the handshake path covers you.*
3. **Download** → join Wi-Fi `MadHatter` / `madhatter`, open `http://192.168.4.1`, grab the `hs_*.pcap`.
4. Crack offline (your own network):
   ```bash
   hcxpcapngtool capture.pcap -o hash.hc22000
   hashcat -m 22000 hash.hc22000 wordlist.txt
   ```

---

## Guardian: what it can and can't do

Guardian is a passive **wireless intrusion detection** mode — pocket it in a cafe and it watches for someone attacking the airspace. Worth being straight about the physics, because other tools aren't:

- **It catches *active* attackers.** Deauth/disassoc floods, open-twin (evil-portal) APs and karma APs all broadcast frames, so they're detectable and get logged with the offender's MAC, NIC vendor (via OUI, unless randomized), channel, and a live RSSI meter to walk toward them. Note: a plain duplicate SSID on another BSSID is *not* flagged — that's normal mesh/extender/multi-AP behavior, not an attack, so flagging it would just cry wolf.
- **It cannot "trace an attacker's IP."** Deauth, karma and evil-twin attacks are 802.11 *management* frames — they carry **MAC addresses, not IP addresses**. There is no origin IP in the frame to recover. The real-world way to find the attacker is MAC + vendor + **RSSI direction-finding** (the fox-hunt view), which is what Guardian gives you.
- **It cannot detect passive sniffing.** A device in monitor mode transmits nothing, so it's physically undetectable. Any tool claiming otherwise is guessing.
- **IP-layer MITM** (ARP spoof, rogue DHCP) lives at layer 3 and is only visible once you're *joined* to the network inspecting ARP/DHCP — out of scope for a roaming passive monitor.

---

## Roadmap

- [x] Clientless PMKID (association attack)
- [x] Privacy auditor (probe-request leak scanner)
- [x] Guardian WIDS (deauth/evil-twin/karma detection + RSSI locator)
- [x] Deep-sleep / power-off
- [ ] LoRa out-of-band alerting (push Guardian alerts over the SX1262)
- [ ] On-device signal-strength meter in scan
- [ ] SD card support (if an expansion adds a slot)
- [ ] Config saved to flash (channels, timings)

---

## Credits

Built from scratch for the Heltec WiFi LoRa 32 V4. The core-3.x sanity-check bypass technique is well documented in the ESP32 security community. Uses the [U8g2](https://github.com/olikraus/u8g2) display library.

## License

MIT — see [LICENSE](LICENSE).
