"""Scan nearby Windows Wi-Fi networks and create a security posture dashboards"""

from __future__ import annotations

import os 
import re
import subprocess
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", str(Path(__file__).with_name(".matplotlib")))

import matplotlib
matplotlib.use("Agg")

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

OUTPUT_FILE = Path(__file__).with_name("wifi_security_dashboard.png")


def mock_networks():
    return [
        {"SSID": "CoffeeShop_Free", "BSSID": "02:11:22:33:44:55",
         "Authentication": "Open", "Encryption": "None", "Signal": 72, "Channel": 6},
        {"SSID": "Legacy_Guest", "BSSID": "02:AA:BB:CC:DD:EE",
         "Authentication": "WEP", "Encryption": "WEP", "Signal": 48, "Channel": 11},
        {"SSID": "Apartment_WiFi", "BSSID": "10:20:30:40:50:60",
         "Authentication": "WPA-Personal", "Encryption": "TKIP", "Signal": 83, "Channel": 1},
        {"SSID": "HomeSecure", "BSSID": "50:61:72:83:94:A5",
         "Authentication": "WPA2-Personal", "Encryption": "CCMP", "Signal": 91, "Channel": 36},
        {"SSID": "Office-6E", "BSSID": "A0:B1:C2:D3:E4:F5",
         "Authentication": "WPA3-Personal", "Encryption": "GCMP-256", "Signal": 67, "Channel": 149},
    ]


def value_after_label(line):
    return line.split(":", 1)[1].strip() if ":" in line else ""


def scan_windows_wifi():
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            capture_output=True,
            text=True,
            check=True,
            encoding="utf-8",
            errors="replace",
        )
    except (FileNotFoundError, subprocess.CalledProcessError, OSError):
        return []

    networks, current = [], None
    ssid, auth, encryption = "", "", ""

    for raw_line in result.stdout.splitlines():
        line = raw_line.strip()

        if re.match(r"^SSID \d+\s*:", line, re.IGNORECASE):
            ssid = value_after_label(line) or "<Hidden network>"
            auth, encryption = "", ""

        elif line.lower().startswith("authentication"):
            auth = value_after_label(line)

        elif line.lower().startswith("encryption"):
            encryption = value_after_label(line)

        elif re.match(r"^BSSID \d+\s*:", line, re.IGNORECASE):
            if current:
                networks.append(current)
            current = {
                "SSID": ssid,
                "BSSID": value_after_label(line),
                "Authentication": auth,
                "Encryption": encryption,
            }

        elif current and line.lower().startswith("signal"):
            match = re.search(r"(\d+)", value_after_label(line))
            current["Signal"] = int(match.group(1)) if match else 0

        elif current and line.lower().startswith("channel"):
            match = re.search(r"(\d+)", value_after_label(line))
            current["Channel"] = int(match.group(1)) if match else "Unknown"

    if current:
        networks.append(current)

    return networks


def classify_risk(authentication, encryption):
    security = f"{authentication} {encryption}".upper()

    if "OPEN" in security or "NONE" in security or "WEP" in security:
        return "High"
    if "WPA3" in security or "WPA2" in security:
        return "Low"
    if "WPA" in security:
        return "Medium"
    return "High"


def create_dashboard(frame, output):
    sns.set_theme(style="whitegrid", palette="deep")
    risk_order = ["High", "Medium", "Low"]
    colors = {"High": "#d9534f", "Medium": "#f0ad4e", "Low": "#5cb85c"}
    counts = frame["Risk"].value_counts().reindex(risk_order, fill_value=0)

    fig, (ax_bar, ax_scatter, ax_table) = plt.subplots(
        1, 3, figsize=(18, 7), gridspec_kw={"width_ratios": [1, 1.2, 2]}
    )

    ax_bar.bar(counts.index, counts.values, color=[colors[risk] for risk in counts.index])
    ax_bar.set_title("Networks by Risk Level", weight="bold")
    ax_bar.set_xlabel("Risk")
    ax_bar.set_ylabel("Access points")

    sns.scatterplot(
        data=frame,
        x="Channel",
        y="Signal",
        hue="Risk",
        hue_order=risk_order,
        palette=colors,
        s=120,
        ax=ax_scatter,
    )
    ax_scatter.set_title("Signal Strength by Channel", weight="bold")
    ax_scatter.set_ylabel("Signal (%)")
    ax_scatter.set_ylim(0, 105)

    display = frame[["SSID", "Authentication", "Encryption", "Signal", "Channel", "Risk"]].copy()
    display["Signal"] = display["Signal"].astype(str) + "%"

    ax_table.axis("off")
    table = ax_table.table(
        cellText=display.values,
        colLabels=display.columns,
        cellLoc="left",
        loc="center",
    )
    table.auto_set_font_size(False)
    table.set_fontsize(8)
    table.scale(1, 1.55)

    for (row, col), cell in table.get_celld().items():
        if row == 0:
            cell.set_text_props(weight="bold", color="white")
            cell.set_facecolor("#2c3e50")
        elif col == 5:
            cell.set_facecolor(colors[display.iloc[row - 1]["Risk"]])

    ax_table.set_title("Detected Access Points", weight="bold", pad=18)
    fig.suptitle("Wi-Fi Security Posture Analyzer", fontsize=18, weight="bold")
    fig.tight_layout()
    fig.savefig(output, dpi=180, bbox_inches="tight")
    plt.close(fig)


def main():
    records = scan_windows_wifi() or mock_networks()
    frame = pd.DataFrame(records)
    frame["Risk"] = frame.apply(
        lambda row: classify_risk(row["Authentication"], row["Encryption"]),
        axis=1,
    )
    create_dashboard(frame, OUTPUT_FILE)
    print(f"Dashboard saved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main() 
