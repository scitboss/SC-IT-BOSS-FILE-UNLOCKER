<div align="center">

<!-- ═══════════════════════════════════════════════════════════════ -->
<!--                       ANIMATED HEADER                         -->
<!-- ═══════════════════════════════════════════════════════════════ -->

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=700&size=32&duration=2800&pause=800&color=FF8C1A&center=true&vCenter=true&width=900&lines=SC-IT+BOSS+FILE+UNLOCKER;Professional+Multi-Format+Unlocker;Offline+%7C+Secure+%7C+Fast;DEVELOPED+BY+CHOWDHURY-VAI" alt="Typing SVG" />

<img src="https://capsule-render.vercel.app/api?type=waving&color=FF8C1A&height=120&section=header&text=SC-IT%20BOSS%20FILE%20UNLOCKER&fontSize=32&fontColor=ffffff&animation=fadeIn&fontAlignY=38" width="100%"/>

### 🔓 Professional Multi-Format File Password Recovery & Unlocking Tool

<!-- BADGES -->
![Version](https://img.shields.io/badge/version-1.3.0-FF8C1A?style=for-the-badge&logo=github)
![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D6?style=for-the-badge&logo=windows)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-3DDC84?style=for-the-badge)
![Offline](https://img.shields.io/badge/100%25-OFFLINE-brightgreen?style=for-the-badge&logo=shield)

<!-- ANIMATED DIVIDER -->
<img src="https://user-images.githubusercontent.com/73097560/115834477-dbab4500-a447-11eb-908a-139a6edaec5c.gif" width="100%">

</div>

---

## 📖 Table of Contents

- [✨ Overview](#-overview)
- [🎯 Features](#-features)
- [🖼️ Screenshots](#️-screenshots)
- [📦 Supported Formats](#-supported-formats)
- [⚙️ Installation](#️-installation)
- [🚀 Usage](#-usage)
- [🛠️ Build EXE](#️-build-exe)
- [🧪 Testing](#-testing)
- [🩺 Troubleshooting](#-troubleshooting)
- [🔒 Security & Privacy](#-security--privacy)
- [👨‍💻 Developer](#-developer)
- [📄 License](#-license)

---

- #### **Option 1 — Download the EXE (recommended)**

1. Go to the [**Releases**](https://github.com/scitboss/SC-IT-BOSS-FILE-UNLOCKER
/releases) page
2. Download the latest **`SC-IT-BOSS-FILE-UNLOCKER.exe`**
3. Double-click to run — **no installation required** ✅



## ✨ Overview

**SC-IT BOSS FILE UNLOCKER** is a modern Windows desktop application that helps users regain access to **their own** password-protected files using passwords they already know or have in a local wordlist.

> ⚡ **Offline-first.** No uploads. No servers. No telemetry.
> 🔐 **Originals never touched.** Unlocked copy saved separately.

<div align="center">
  <img src="https://media.giphy.com/media/qgQUggAC3Pfv687qPC/giphy.gif" width="500" alt="demo animation" />
  <br/>
  <sub>👉 Replace this GIF with your own app demo (see Screenshots section)</sub>
</div>

---

## 🎯 Features

<table>
<tr>
<td width="50%">

### 🚀 Core
- ✅ Multi-format password testing
- ✅ Local TXT/CSV wordlists
- ✅ Drag & drop support
- ✅ Auto-unlock on match
- ✅ Progress + pause/resume/stop
- ✅ Original file never modified

</td>
<td width="50%">

### 🎨 UI
- 🌑 Dark professional dashboard
- 🟧 Orange & white accents
- 📊 Smooth progress bars
- 📝 Scan history (last 200)
- 🔗 Clickable developer links
- ⚙️ One-click dependency setup

</td>
</tr>
</table>

---

## 🖼️ Screenshots

<img src="https://imgup.softkeybazar.com/uploads/1797179043_67e46c7eaa03.png" width="100%" alt="divider">

---

## 📦 Supported Formats

| Format | Extension | Password Detection | Auto-Unlock | Notes |
|:-------|:----------|:------------------:|:-----------:|:------|
| Microsoft Word | `.docx` | ✅ Encryption | ✅ | Editing protection detected |
| Microsoft Excel | `.xlsx` | ✅ Encryption | ✅ | Sheet/workbook protection detected |
| Microsoft PowerPoint | `.pptx` | ✅ Encryption | ✅ | Preserves slides & animations |
| PDF | `.pdf` | ✅ Opening password | ✅ | Requires `pikepdf` or `PyPDF2` |
| ZIP | `.zip` | ✅ AES / ZipCrypto | ✅ | Uses `pyzipper` for AES |
| 7-Zip | `.7z` | ✅ Password | ✅ | Requires `py7zr` |
| RAR | `.rar` | ✅ Password | ✅ | Requires `rarfile` + **UnRAR.exe** |
| Legacy Office | `.doc .xls .ppt` | ⚠️ Best-effort | ❌ | Convert to OOXML first |
| Text / CSV | `.txt .csv` | N/A | N/A | Info only |

---

## ⚙️ Installation

### 📋 Prerequisites

- **Windows 10 or 11** (64-bit)
- **Python 3.11 or 3.12** (recommended) — [Download](https://www.python.org/downloads/)
  - ⚠️ During install, **check "Add Python to PATH"**

---

### 🅰️ Option A — Run as `.py` (fastest for testing)

#### 1️⃣ Clone / download
```bash
git clone https://github.com/scitboss/SC-IT-BOSS-FILE-UNLOCKER.git
cd SC-IT-BOSS-FILE-UNLOCKER
python SC-IT-BOSS-FILE-UNLOCKER.py
Or
python3 SC-IT-BOSS-FILE-UNLOCKER.py
