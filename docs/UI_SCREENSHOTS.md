# RAA Studio Web UI — Screenshots

A visual walkthrough of the **RAA Studio (`v4.0.0`) Setup & Tool Manager Web UI** (`raa setup-ui`), covering all 10 navigation tabs in order.

---

## 1. Setting Wizard

5-step onboarding console (**Workspace & Operational Profile**) for selecting an active reversing persona (`Core Decompilation`, `Full Offensive & Rebuilding`, `Living Canvas UI Studio`, `Enterprise Swarm & Mesh`), provisioning core tools, configuring channels, and initializing security policies.

![Setting Wizard](ScreenShots/01-Setting_Wizard.png)

---

## 2. Workspace

**Persistent Workspace & Audit Database** view displaying the isolated `.raa-workspace/` root, active `raa.sqlite3` immutable audit ledger, `memory/MEMORY.md` procedural memory, and live **System Runtimes & Prerequisites** checks (`Java / JDK`, `Node.js & NPM`, `Python`, `.NET SDK`, `Git`, and `Android ADB`).

![Workspace](ScreenShots/02-Workspace.png)

---

## 3. TV Studio

**Android TV & 10-Foot Living Canvas UI Studio** (`CleanYourTV + Compose TV M3`) for scanning TV apps over ADB (`TV IP:Port`), redesigning TV apps and launcher docks into Compose Material 3 (`midnight-glass` theme), safely disabling/restoring TV bloatware (`pm disable-user --user 0`), and generating Redesign Docs (`.md`).

![TV Studio](ScreenShots/03-TV_Studio.png)

---

## 4. MCP Mesh

**External MCP Connectors & Ecosystem Mesh** (`11` available connectors) with category and status filters, search, custom MCP server registration (`+ Add Custom MCP Server`), and 1-click `Configure & Connect` / `Stage` controls for GitHub, Playwright, Postman, Apify, Nacos, Android Management, Stitch, Craft Anything, and Mobile MCP.

![MCP Mesh](ScreenShots/04-MCP_Mesh.png)

---

## 5. Tools

**Reversing Engine Toolchain & Binaries** (`27` tools across Decompilation, Rebuilding, Device & Control, Native & Disasm, Signing, Security & Dynamic, and Network) with `Download All Missing`, `+ Add Custom Tool`, local path inspection, `Verify`, `Delete`, and `Download` actions.

![Tools](ScreenShots/05-Tools.png)

---

## 6. Skills

**Agent Skills & Playbooks** (`23` built-in `SKILL.md` playbooks) with category filters, search, custom skill addition (`+ Add Custom Skill`), `View SKILL.md` preview, and 1-click installation into `.raa-workspace/skills` (`Install` / `Install All Skills`).

![Skills](ScreenShots/06-Skills.png)

---

## 7. Wi-Fi Devices

**Connected Wi-Fi Mobile Devices** scanner and Wireless ADB manager supporting manual `IP:Port` + 6-digit `Pair Code` pairing, `Pair with QR Code`, `Connect Wireless ADB`, and an Android 11+ Wireless Debugging quick setup guide.

![Wi-Fi Devices](ScreenShots/07-WiFiDivices.png)

---

## 8. Mobile Channels

**Two-Way Mobile Channels (Telegram & WhatsApp)** console for configuring the **Telegram Bot Gateway** (`@BotFather` token + Chat ID), **WhatsApp Web Bridge** (Baileys QR pairing or phone linking), and **Notification Cadence & Intensity** (`Start & End Only`, `Every 1 min`, `Every 5 min`, `Every 10 min`).

![Mobile Channels](ScreenShots/08-Mobile_Channels.png)

---

## 9. Vault & Shield

**Zero-Knowledge Vault & Content Shield** (`AES-256-GCM • Log Redaction Active`) for storing encrypted API tokens/credentials (`{{KEY_NAME}}` references), viewing masked fingerprints, and running the **Prompt Injection & Secret Redaction Shield Test** (`Wrap, Redact & Quarantine`).

![Vault & Shield](ScreenShots/09-Vault&Sheild.png)

---

## 10. Config Editor (JSON Live)

**Configuration Manager & Live JSON Editor** (`config/`) for inspecting, validating (`Valid JSON`), formatting (`Format JSON`), and saving live JSON configs across `menu.json`, `tools.json`, `mcp.json`, `mobile_channels.json`, `profile.json`, `tvstudio.json`, `vault&shield.json`, and `workspace.json`.

![Config Editor](ScreenShots/10-Config_Editor.png)
