<div align="center">

<img src="logo.png" alt="Lâche mon Android ! logo" width="200">

# Lâche mon Android !

**Take back control of your Android phone from your PC.**<br>
Debloat + spyware detection, without installing anything on the phone.

![Platform](https://img.shields.io/badge/platform-Linux-informational)
![C++17](https://img.shields.io/badge/C%2B%2B-17-blue)
![Interface](https://img.shields.io/badge/interface-Dear%20ImGui-8A2BE2)
![ADB](https://img.shields.io/badge/connection-ADB%20Wi--Fi%20and%20USB-3DDC84)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)

[Features](#-features) •
[Installation](#-installation) •
[Usage](#-usage) •
[Limitations](#️-known-limitations) •
[Credits](#-credits-and-licenses)

🇫🇷 [Français](README.md)

</div>

---

**Lâche mon Android !** is a small graphical tool that drives an Android phone through **ADB** (Android Debug Bridge), over Wi-Fi or through a USB cable. It lets you:

- 🧹 **remove useless apps** (bloatware) and those that track the user;
- 🕵️ **look for known spyware** (stalkerware, Pegasus, Predator…) using the indicators from Amnesty International's [MVT](https://github.com/mvt-project/mvt) project.

The program only runs `adb` commands: **no app is installed on the phone**.

> [!WARNING]
> **This is not an antivirus.** It detects *known* spyware and flags suspicious access. It does not provide continuous protection and does not detect conventional malware (banking trojans, adware…).

## ✨ Features

### 🧹 Debloat

| Section | Content | Actions |
|---|---|---|
| **Bloatwares** | Built-in list + apps rated safe to remove by [UAD-ng](https://github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation) ("Recommended") | Désactiver (Disable) · Désinstaller (Uninstall) · Remplacer (Replace) |
| **Suppression avancée** (Advanced removal) | UAD-ng "Advanced": may remove a useful feature | Désactiver · Désinstaller |
| **Suppression experte** (Expert removal) | UAD-ng "Expert": may break part of the system | Désactiver · Désinstaller |
| **Applications problématiques** (Problematic apps) | Tracking or advertising (Facebook, TikTok, Temu…) | Désactiver · Désinstaller · Remplacer |
| **Applications désactivées** (Disabled apps) | Everything that is disabled on the phone | Réactiver (Re-enable) |
| **Applications désinstallées** (Uninstalled apps) | System apps removed for the user | Réinstaller (Reinstall) |

- 🔁 **Everything is reversible**: uninstalling uses `pm uninstall --user 0`. The APK stays in the system and the app can be reinstalled from « Applications désinstallées » (Uninstalled apps). Its data, however, is lost, and a confirmation is requested.
- 🛑 Apps at the UAD-ng **"Unsafe" level are never offered** (risk of a phone that no longer boots).
- 📂 The advanced and expert sections are **collapsed by default** and **hidden when empty**.
- 💬 On hover: package name, **UAD-ng description** (in English) and apps that depend on it.

### 🕵️ Spyware detection

On every connection, the phone is checked against the **indicators of compromise** (IOC) used by MVT: about **11,600 indicators** from Amnesty International, Echap ([stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators)), Citizen Lab, Google, etc., of which about **4,800** can be checked via ADB (see [Known limitations](#️-known-limitations)).

| Check | Method |
|---|---|
| Package names | `pm list packages` |
| SHA-256 hash of APKs (third-party apps) | `sha256sum` computed on the phone |
| APK signing certificate (SHA-1 / SHA-256) | Reading of the v2/v3 signing block (v1 as fallback): only a few KiB transferred per app |
| Running processes | `ps -A`. Names identical to an Android system program are discarded, since many indicators come from iOS |
| System properties | `getprop` |
| Known files | `/sdcard` and `/data/local/tmp`, the only folders readable without root |

In addition to the indicators, the program flags:

- **third-party apps with sensitive access**: accessibility service, device administrator, notification access. The mention « hors magasin » (sideloaded) is added if the app was installed from an APK file or through ADB;
- **weakened settings**: Play Protect disabled, verification of ADB installs disabled, root (su / Magisk), unlocked bootloader.

⏱️ About 6 s for the first scan, 2 s afterwards (hashes are cached).

🧾 **Reliable scan, or flagged as incomplete**: every command sent to the phone ends with an end marker, and an `adb get-state` is run at the end of the scan. The whole result is marked **« Analyse incomplète »** (Incomplete scan) if:

- the phone disappears along the way, or a command did not run to completion;
- a list of apps could not be read (the `android` system package must always be in it);
- a check failed on the phone (for example `settings` or `pm` returning an error). It is then shown as **« non vérifié »** (not checked), never « activé » (enabled), « non détecté » (not detected) or « rien trouvé » (nothing found).

> [!CAUTION]
> **If a stalkerware is detected, do not remove it right away.** Removing it often alerts the person who installed it. First contact a specialized organization.

### 📄 Scan report

The **Générer un rapport** ("Generate a report") button offers two types of report:

| Type | Content | Format |
|---|---|---|
| **Basic** (default) | Device, how the scan went (complete or not), spyware, sensitive access, security settings checked one by one (or « non vérifié »), number of apps per category, databases used and **limitations of the scan** | **PDF** (default) or **HTML** |
| **Full** | Technical examination report, for an expert, an organization or a court case, along with an **evidence folder** | **PDF** and **HTML** |

- The basic report is saved in the **Documents** folder (`~/Documents` or `XDG_DOCUMENTS_DIR`), under a name like `Rapport_Ulefone_Armor_22_2026-11-27_12h31.pdf`. An existing report is **never overwritten** and the file is readable only by its owner.

<details>
<summary>The full report and its evidence folder</summary>

**Before the examination**, the program asks for:
- confirmation that the phone **belongs to the person requesting the examination**, with their **written consent** (examining a third party's phone without their knowledge is an offense);
- the examiner's name, a case number, the phone's chain of custody and its condition on receipt.

**The collection** only runs **read-only** commands, taken from a closed list: properties, packages, battery, sensitive access (appops), accessibility, adb keys, users, mounts, SHA-256 hashes of third-party APKs, then the indicator search. Collections that expose private life are **disabled by default**, one checkbox each:
- app usage;
- location;
- Wi-Fi networks;
- accounts;
- databases;
- system log;
- full bug report.

**The evidence folder** is a brand-new folder (permissions `0700`) that contains:

| File | Content |
|---|---|
| raw outputs | one per command, with [androidqf](https://github.com/mvt-project/androidqf) names when they exist (readable by `mvt-android check-androidqf`) |
| `acquisition.json`, `command.log` | each command, with its UTC time, its return code and the SHA-256 hash of its output |
| reports | the full report in PDF and HTML |
| `hashes.csv` | the SHA-256 hash of all the files above |

Each file is created with `0600` and none is ever overwritten. In the log's command lines, the phone's address is replaced by `[appareil]`.

**The report** contains:
- a summary and an overview of the findings;
- the examined device and the phone's clock offset from the PC;
- the method, with the hash of the program and of adb;
- the indicator databases used, with the hash of each file;
- the findings, the **timeline** of installs, removals and sensitive access, with known spyware recently removed according to the battery history;
- the interpretation with a confidence level, and the limitations;
- the actions taken during the session and the signatures.

**Timestamping** is optional. You can send **only the hash** of `hashes.csv` to an RFC 3161 timestamping server chosen by the user. Otherwise, the PC's system time is recorded, and marked as not certified.

</details>

## 📦 Installation

### AppImage (the simplest)

Download `lache_mon_android-…-x86_64.AppImage` from the [Releases](https://github.com/codenapol/lache-mon-android/releases), then:

```bash
chmod +x lache_mon_android-*-x86_64.AppImage
./lache_mon_android-*-x86_64.AppImage
```

Nothing to compile or install: `adb`, SDL2, OpenSSL and the font are included. Only `curl` must be present (to download the lists). If the AppImage refuses to start because FUSE is missing (in a container for example), run it with the `--appimage-extract-and-run` option. Works on any x86_64 distribution with glibc ≥ 2.31 (Ubuntu 20.04, Debian 11, Fedora, Arch… and newer).

> [!IMPORTANT]
> **Only the AppImage published in this repository's Releases is official.** No APK exists: the program runs on the PC, never on the phone. Check the hash with `sha256sum -c lache_mon_android-*.AppImage.sha256`.

### Building from source

#### Prerequisites

Tested on Kali / Debian.

```bash
sudo apt install build-essential libsdl2-dev libgl-dev libssl-dev libsdl2-image-dev adb curl fonts-noto-core
```

<details>
<summary>What is each dependency for?</summary>

| Dependency | Role |
|---|---|
| `g++` (C++17) | Compilation |
| SDL2 + OpenGL | Window and rendering |
| OpenSSL (`libcrypto`) | Reading APK signing certificates |
| SDL2_image | Logos of alternative apps, whatever their format (PNG, WebP, JPEG, SVG…) |
| `adb` | Communication with the phone |
| `curl` | Downloading the lists |
| Noto Sans *(optional)* | Interface font (otherwise default font) |

[Dear ImGui](https://github.com/ocornut/imgui) (v1.91.5) is included as a git submodule in `imgui/`. If you cloned without `--recursive`: `git submodule update --init`.

</details>

#### Building

```bash
git clone --recursive https://github.com/codenapol/lache-mon-android.git
cd lache-mon-android
make
./lache_mon_android
```

> [!NOTE]
> Keep `logo.bmp` and the `photo de telephone/` and `tuto/` folders next to the executable: they are loaded at startup (`tuto/` the first time the tutorial is opened).

#### Debug mode

```bash
./lache_mon_android --debug   # or: LACHE_DEBUG=1 ./lache_mon_android
```

Each adb command is shown in the terminal with its return code, its duration and its full output (for binary files such as APKs, only their size).

> [!CAUTION]
> **Nothing is masked**: the IP address, the port, the serial number and the phone's data appear in plain text. Reread the log before sharing it, for example in an issue.

#### Tests

```bash
make test   # tests without a phone or interface (a fake adb simulates the phone)
```

## 🚀 Usage

### 1. Enable wireless debugging on the phone

> [!TIP]
> **Step by step on video:** click **Lancer le tuto** ("Launch the tutorial"), under « Se connecter » ("Connect"). The tutorial comes in two versions: **Sans fil** (Wireless) and **USB** (for a cable connection, **Connexion USB** ("USB connection") button at the top right).

<p align="center">
  <img src="docs/tuto_application.gif" alt="The wireless connection tutorial in the app, step by step" width="640">
</p>

<details>
<summary>Fallback: pairing from the terminal</summary>

```bash
adb pair IP:PAIRING_PORT   # then enter the 6-digit code shown on the phone
```
</details>

### 2. Connect

In the program, enter the **IP address** shown on the « Débogage sans fil » (Wireless debugging) screen, then:

- click **Découverte automatique** ("Automatic discovery") next to the Port field: the program finds the port on its own;
- or copy the **port** shown on the phone.

Then click **Se connecter** ("Connect").

> [!TIP]
> The connection port is **not** the same as the pairing port, and it changes every time wireless debugging is enabled: that is where automatic discovery comes in handy.

<details>
<summary>How does automatic discovery work?</summary>

1. The program checks that the address entered is a valid IPv4 address.
2. It looks for the port advertised by the phone on the local network (**mDNS**, `adb mdns services`).
3. Otherwise (PC and phone on different subnets, mDNS blocked…), it **scans ports 30000 to 60999**, where Android places wireless debugging, as well as 5555. Allow 1 to 3 seconds.
4. Each open port is **verified with the adb protocol**: another service open on the phone is never mistaken for the right port. Nothing is requested or changed on the phone.

</details>

### 3. Download the lists

On first launch, click **Télécharger** ("Download") (and later **Mettre à jour**, "Update"). This link fetches both the anti-spyware database and the UAD-ng debloat list.

<details>
<summary>Where is the data stored?</summary>

In `~/.local/share/lache_mon_android/` (or `$XDG_DATA_HOME/lache_mon_android/`):

```
lache_mon_android/
├── indicateurs/      # STIX2 files of the MVT indicators + sources.tsv + derniere_maj
├── alternatives/     # version and logo of the alternatives (cache, for offline mode)
└── uad_lists.json    # UAD-ng debloat list
```

If [MVT](https://github.com/mvt-project/mvt) is installed, its own indicators (`~/.local/share/mvt/indicators/`) are read too.

</details>

## 📱 Tested smartphones

| Model | Tester | Link |
|---|---|---|
| Ulefone Armor 22 | [@codenapol](https://github.com/codenapol) | — |
| Fairphone 5 (Android 15) | [@mqu](https://github.com/mqu) | [#3](https://github.com/codenapol/lache-mon-android/issues/3#issuecomment-7259725779) |
| OPPO A54 5G (Android 13) | [@mqu](https://github.com/mqu) | [#3](https://github.com/codenapol/lache-mon-android/issues/3#issue-6681064699) |
| Xiaomi Redmi Note 9 — M2003J15SC (Android 10) | [@mqu](https://github.com/mqu) | [#3](https://github.com/codenapol/lache-mon-android/issues/3#issuecomment-7259045952) |

Have you tested the tool on another phone? Report the model in [issue #3](https://github.com/codenapol/lache-mon-android/issues/3).


## ⚠️ Known limitations

- **Linux only** for now.
- **`dumpsys` output varies between manufacturers:** other models may give incomplete results.
- **Without root, some of the indicators cannot be used**: the roughly 6,800 domain, URL and IP address indicators mostly concern SMS and browsing history, which cannot be read via ADB on a recent Android.
- The « Accès sensibles » (Sensitive access) section also lists **legitimate apps** (password managers, call blocking…). Check before removing anything.
- UAD-ng descriptions are **in English**.
- **RFC 3161 timestamping**: the program checks that the token does carry the hash of `hashes.csv` and its own nonce, but **not the authority's signature**. Keep the `.tsr` file and have it verified if needed, for example with `openssl ts -verify`.


## 📜 Credits and licenses

| Component | Use | License |
|---|---|---|
| [Dear ImGui](https://github.com/ocornut/imgui) | Interface, `imgui/` submodule (v1.91.5) | MIT |
| [UAD-ng](https://github.com/Universal-Debloater-Alliance/universal-android-debloater-next-generation) | Debloat list, **downloaded at runtime** | GPL-3.0 |
| [mvt-indicators](https://github.com/mvt-project/mvt-indicators), [Amnesty Tech](https://github.com/AmnestyTech/investigations), [Echap](https://github.com/AssoEchap/stalkerware-indicators) | Indicators of compromise, **downloaded at runtime** | See each repository |
| SDL2, SDL2_image, OpenSSL | System libraries | zlib, zlib, Apache-2.0 |
| [F-Droid](https://f-droid.org), publishers' websites | Version and logo of alternatives, **downloaded at runtime** | See each app |

> [!IMPORTANT]
> The lists (UAD-ng, indicators) are **downloaded** at runtime rather than bundled: this way they always stay up to date, and each source keeps its own license.


**License of this project:** [GNU GPL v3.0 or later](LICENSE). Copyright © 2026 codenapol.
