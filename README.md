# Wi-Fi Security Posture Analyzer

A Python tool that scans nearby Windows Wi-Fi networks, checks their security type, assigns a security risk level, and generates a dashboard image.

## Features

- Scans nearby Wi-Fi access points using Windows `netsh`
- Collects SSID, authentication type, encryption, signal strength, and channel
- Assigns a risk level:
  - **High:** Open or WEP networks
  - **Medium:** WPA networks
  - **Low:** WPA2 or WPA3 networks
- Uses mock sample data if a Wi-Fi scan is unavailable
- Creates a dashboard named `wifi_security_dashboard.png`

## Requirements

- Windows
- Python 3.10 or newer
- Wi-Fi adapter enabled

## Project Files

```text
wifi-security-posture-analyzer/
├── wifi_analyzer.py
├── requirements.txt
└── README.md
```

## Installation

1. Download this repository as a ZIP file and extract it, or clone it with Git.

2. Open PowerShell inside the project folder.

3. Create a virtual environment:

```powershell
python -m venv .venv
```

4. Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

5. Install the required packages:

```powershell
pip install -r requirements.txt
```

## Run the Analyzer

Run:

```powershell
python wifi_analyzer.py
```

The program scans nearby Wi-Fi networks and creates:

```text
wifi_security_dashboard.png
```

Open that file to see the dashboard.

## How It Works

The program runs the Windows command:

```powershell
netsh wlan show networks mode=bssid
```

It reads the available Wi-Fi networks and their advertised security settings. Each network is classified by its security type, then pandas, matplotlib, and seaborn are used to create a dashboard.

If Windows cannot scan networks, the script automatically uses built-in sample data so that the project can still run.

## Disclaimer

This project only reads publicly broadcast Wi-Fi network information from the computer it runs on. It does not connect to, access, attack, or modify any Wi-Fi network.
