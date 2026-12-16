# rCodex Traffic Monitor Plugin (`abner.traffic-monitor`)

An rCodex sandboxed UI plugin + lightweight macOS background collector that monitors local network traffic and distinguishes **proxy traffic (via FlClash / Mihomo)** vs **direct / non-proxy traffic**.

## Features
- Time ranges: **1h**, **Today**, **24h**, **7d**, **All**
- Summary cards: Proxy total (up/down), Direct total, Proxy ratio %, Active connections
- Hourly stacked bar trend (Proxy vs Direct)
- Top Proxy Processes & Top Proxy Hosts
- Reads data via rCodex official `window.rcodex.storage.get("snapshot")` (works both locally and remotely over HTTPS)

## Quick Start (macOS + FlClash + rCodex)
1. Enable **External Controller** (`127.0.0.1:9090`) in FlClash settings (and optionally `find-process-mode: always` for process names).
2. Install this plugin into `~/.rcodex/plugins/abner.traffic-monitor/` and enable it in rCodex.
3. Copy `collector/collector.py` to `~/.rcodex/traffic-monitor/collector.py` and configure `collector/org.rcodex.traffic-monitor.plist.example` as a macOS LaunchAgent (`~/Library/LaunchAgents/org.rcodex.traffic-monitor.plist`, replacing `__HOME__` with your `$HOME`).
4. Load the LaunchAgent:
   ```bash
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.rcodex.traffic-monitor.plist
   ```
