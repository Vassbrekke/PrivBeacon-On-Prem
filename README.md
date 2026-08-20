# PrivBeacon On-Prem

Lightweight privacy scanner for **air-gapped networks**, **home labs**, and **Raspberry Pi** deployments.

This is the published source for the PrivBeacon on-prem agent (Vassbrekke AS). Publishing the source lets you inspect it. That is not an independent third-party security audit.

> **Pro or Enterprise** is required for dashboard setup, agent API keys, and optional cloud sync. Local scans and JSON export work without an account.

## Why on-prem?

Some environments cannot send traffic to the cloud:

- Regulated industries (healthcare, finance)
- Air-gapped development networks
- Local IoT device audits (smart home, industrial sensors)

The agent runs locally, stores reports on disk, and can optionally sync to your PrivBeacon dashboard when connectivity is available.

## Quick start (Raspberry Pi)

Requires **Node.js 18+**.

```bash
git clone https://github.com/Vassbrekke/PrivBeacon-On-Prem.git
cd PrivBeacon-On-Prem
npm install

# Scan a single URL or local device
node index.js scan --url http://192.168.1.100
```

Sign in to [PrivBeacon](https://privbeacon.com) with a **Pro or Enterprise** plan, then open **Dashboard → On-Prem** for your setup guide and agent API key.

## Commands

```bash
# Scan a single URL or local device
node index.js scan --url http://192.168.1.100

# Scan entire subnet
node index.js scan --subnet 192.168.1.0/24

# IoT-focused scan (common smart device IPs)
node index.js scan --subnet 192.168.1.0/24 --iot-mode

# Export reports for manual transfer (air-gapped)
node index.js export --format json > report.json
```

## Hardware

| Device | RAM | Storage | Notes |
|--------|-----|---------|-------|
| Raspberry Pi 4 | 512MB+ | 1GB SD | Recommended |
| Raspberry Pi 3 | 1GB | 1GB SD | Works, slower scans |
| Any Linux x64 | 256MB+ | 100MB | Docker/VM deployments |

## Air-gapped workflow

1. Install the agent on the isolated network
2. Run subnet scans against local IoT/web endpoints
3. Export JSON reports to USB
4. Import into the PrivBeacon dashboard (Pro or Enterprise)

## Cloud sync (optional)

Nothing leaves the network unless you set both variables. Dashboard setup uses:

```bash
export PRIVBEACON_API_KEY=your_key
export PRIVBEACON_SYNC_URL=https://privbeacon.com/api/v1/scan
```

Local reports are always written first. Sync is optional and gated by plan.

## Data storage

Reports are stored in `data/reports.json`. No telemetry.

## License

GPL-2.0-or-later. Copyright (C) 2026 Vassbrekke AS.

## Related

- Product: [privbeacon.com](https://privbeacon.com)
- Guide: [On-prem scanner agent](https://privbeacon.com/en/guides/on-prem-agent)
- Operator: [Vassbrekke AS](https://vassbrekke.no)
