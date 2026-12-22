<p align="center">
  <img src="assets/unkn0wnc2.png" alt="Unkn0wnC2" width="320"/>
</p>

<h1 align="center">Unkn0wnC2</h1>

<p align="center">
  <strong>DNS &amp; HTTP Command &amp; Control Framework</strong><br>
  <em>Malleable timing &bull; Shadow Mesh architecture &bull; Malleable HTTP profiles &bull; Encrypted communications</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.9.0-blue" alt="Version"/>
  <img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="License"/>
  <img src="https://img.shields.io/badge/Go-1.26.11+-00ADD8?logo=go" alt="Go"/>
  <img src="https://img.shields.io/badge/C-99-A8B9CC?logo=c" alt="C"/>
</p>

---

Unkn0wnC2 is a DNS and HTTP command and control framework for authorized red team operations and detection engineering. **Archon** is the controller: a server with a web UI, payload builder, task queue and database. **Listeners** are DNS/HTTP edge servers that beacons call back to.

<p align="center">
  <img src="assets/WebUI/dashboard.png" alt="Dashboard" width="700"/>
</p>

## Features

- **Malleable timing** for beacon check-ins and result exfiltration
- **Shadow Mesh**: multiple domains per beacon, switchable at runtime
- **DNS, HTTP or dual transport**, changeable on a live beacon
- **Malleable HTTP profiles** and **malleable payload formats**
- **AES-256-GCM** encrypted protocol, base36 DNS labels
- **MCP for agents**: a hosted `/mcp` endpoint with one-click client config, plus a stdio `unkn0wnc2-mcp` binary

## Quick start

Prerequisites: a Linux server with a public IP, one or more domains whose NS records point at it, and Go 1.26.11+ with GCC and cross-compilers.

```bash
git clone https://github.com/abb3rrant/Unkn0wnC2
cd Unkn0wnC2
sudo ./build.sh
sudo systemctl enable --now unkn0wnc2
```

Open `https://<server-ip>:8443/` and sign in with the credentials printed by the build script. Then:

1. Add a DNS server under **Listeners**
2. Build a beacon under **Payloads**
3. Run it on a test host you own and watch it appear on the **Dashboard**

## Documentation

Full setup, UI walkthroughs with GIFs, command reference, architecture and protocol details are in the wiki:

**https://github.com/abb3rrant/Unkn0wnC2/wiki**

- [HTTP profile reference](docs/http-transport.md)
- [BOF loader notes](docs/bof.md)
- [MCP server setup](https://github.com/abb3rrant/Unkn0wnC2/wiki/MCP)

## Important notes

> [!NOTE]
> This framework has been **heavily vibe coded** with AI assistance. While the author is not a developer, AI coding agents greatly increase what a Red Teamer can build. Components will be refactored over time or by contributors willing to help. Communications have been validated through packet captures.

> [!CAUTION]
> **FOR AUTHORIZED SECURITY TESTING ONLY**
>
> This software is provided for educational and authorized security testing purposes only. Users must:
> - Obtain explicit written authorization before deployment
> - Comply with all applicable local, state, and federal laws
> - Use only in controlled environments with proper authorization
>
> The author is not responsible for misuse or illegal activity. Use at your own risk.

---

[![Buy Me a Coffee](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/abb3rrant)

<p align="center">
  <strong>Unkn0wnC2</strong> &bull; Version 0.9.0<br>
  <em>Licensed under GPL-3.0 &bull; For authorized security testing only</em><br><br>
  <a href="#quick-start">Quick Start</a> &bull;
  <a href="https://github.com/abb3rrant/Unkn0wnC2/wiki">Wiki</a> &bull;
  <a href="https://github.com/abb3rrant/Unkn0wnC2/wiki/Architecture">Architecture</a> &bull;
  <a href="https://github.com/abb3rrant/Unkn0wnC2/wiki/Protocol">Protocol</a> &bull;
  <a href="docs/http-transport.md">HTTP Profiles</a>
</p>
