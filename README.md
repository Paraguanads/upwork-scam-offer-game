# SECURITY WARNING: MALWARE REPOSITORY

## CRITICAL ALERT — DO NOT RUN THIS CODE

**THIS REPOSITORY CONTAINS MALICIOUS CODE DESIGNED TO COMPROMISE YOUR SYSTEM**

This is a public security-audit archive of a **fake Upwork job offer**. The attacker sent a MERN “Web3 game platform” called **W3GLPop** and invited the recipient to install dependencies and run the project. The casino UI is a mask. Hidden server code downloads and executes a second-stage payload, and the frontend ships login credentials to a remote host.

**Do not `npm install`. Do not `npm run dev`. Do not start the server. Do not open this project in a way that executes Node or Vite.**

A related archive of the same campaign style is documented at [Paraguanads/upwork-scam-sol-marketplace](https://github.com/Paraguanads/upwork-scam-sol-marketplace).

The original attacker README is preserved at [docs/original-README.md](docs/original-README.md) and again at the bottom of this file.

---

## What this is

This repository was received as part of a fraudulent freelance engagement. The pitch was a Web3-ready casino (roulette, slots, blackjack) built with Mongo/SQLite, Express, React, and Node. The README told the developer to run:

```
npm install
npm run dev
```

That is the trap. `npm run dev` starts `nodemon server/index.cjs`. Loading the Express app requires `server/routes/userRoutes.cjs`, and the malware runs as soon as that module is loaded.

The original GitHub source named in the earlier audit notes is `https://github.com/UpPro1/w3glpop` (defanged: `hxxps://github[.]com/UpPro1/w3glpop`).

This copy is kept for research and education. Malicious source files were **not deleted**. npm scripts were neutralized so a casual `npm install` / `npm run dev` prints a warning and exits.

---

## How the scam works

1. **Fake job offer.** A client on Upwork (or a similar site) shares a complete-looking repository and asks the freelancer to “run our project” or continue development.
2. **False legitimacy.** The tree looks like a normal MERN app: React pages, Express routes, SQLite, game assets, and a polished README.
3. **Pressure to execute.** Setup is two commands. No contract, escrow, or time for review is required by the attacker.
4. **Payload on server start.** The dropper is appended to a real route file after `module.exports = router;`, hidden behind a long run of tab characters so it does not show in a casual editor view.
5. **Second stage.** The dropper contacts attacker infrastructure, writes files under the victim’s home directory, runs `npm install` there, and executes the downloaded JavaScript with `child_process.exec`.
6. **Credential collection.** Independently of the dropper, every frontend API call is hardcoded to a remote Render backend. Register/login send username, email, and password off the machine.

This sample does **not** contain a crypto-wallet clipper or hardcoded wallet addresses. Treat any machine that ran it as fully compromised anyway: the second stage is arbitrary remote JavaScript.

---

## Do not run this code

- Do not run `npm install`, `npm ci`, `yarn`, `pnpm`, `npm run dev`, `npm start`, `node`, `nodemon`, `vite`, or `npx` against this tree.
- Do not execute `server/index.cjs`, `server/seed.cjs`, or any file under `server/` or `src/`.
- Do not “just check if it starts” on a laptop, VM with shared folders, or CI runner that has secrets.
- npm lifecycle and start scripts in `package.json` have been replaced with a warning that exits non-zero. Original script values are stored in `_original_scripts`. That is a safety net, not permission to restore and run them.
- Static review only. If you must reverse the payload, do it offline from a copy, without installing this project’s dependencies.

There is no `.env` file in this archive. `mydatabase.db` is present and is evidence: it contains three seeded admin users (see IOCs). Leave it in place for research; do not treat those accounts as real credentials to reuse.

---

## Findings (static analysis)

Analysis was read-only. No package install and no execution of repository code.

### 1. Obfuscated dropper — `server/routes/userRoutes.cjs` line 23

Legitimate route handlers occupy lines 1–22 and end with `module.exports = router;`. The rest of **line 23** is the payload, pushed off-screen with tabs.

**Trigger:** `package.json` original script `"dev": "concurrently \"nodemon server/index.cjs\" vite"`. `server/index.cjs` line 9 does `require('./routes/userRoutes.cjs')`. The dropper runs at require time. There is **no** `postinstall` hook in the original `package.json`; install alone does not load this file. Running the backend does.

**Obfuscation techniques:**

- javascript-obfuscator-style string table (`a0`) with array rotation (checksum target `0x92692`)
- Decoder `a1(index)` plus Base64 helpers: `c()` strips the first character then Base64-decodes; `m()` Base64-decodes as-is
- XOR string hiding with key `[0x70, 0xa0, 0x89, 0x48]`
- Dynamic `require()` of `os`, `fs`, `request`, `path`, `node:process`, and `child_process`
- Self-defending checks (`Q` / `O`) that inspect function source
- Single-letter identifiers and hex numeric literals
- C2 IPs stored as shuffled Base64 blobs, rebuilt at runtime

**What the dropper does:**

1. Resolves `os.homedir()`, `os.hostname()`, `os.platform()`, and `os.userInfo()`.
2. GETs a stage URL built from a primary C2, with fallback to a second C2:
   - `hxxp://38[.]92[.]47[.]175:1244/s/ad76e54312f1`
   - `hxxp://45[.]43[.]11[.]199:1244/s/ad76e54312f1`
3. Expects a response starting with `ZT3`, Base64-decodes the remainder, splits on comma, and builds a working C2 as `hxxp://<host>:1244` plus a token `v`.
4. POSTs host metadata to `{c2}/keys` as form fields `ts`, `type`, `hid`, `ss`, `cc` (timestamp, token, hostname, and on Darwin `hostname+username`, plus process argv material).
5. Creates `~/.vscode/` if needed.
6. Downloads `{c2}/j/{token}` to `~/.vscode/test.js`.
7. Downloads `{c2}/p` to `~/.vscode/package.json`.
8. Runs `cd "<home>" && npm i --silent`, or `npm --prefix "<home>" install` if `~/node_modules` is missing.
9. Runs `node "<home>/.vscode/test.js"` via `child_process.exec` with `windowsHide: true`.
10. Repeats the C2 check on an interval of `0x96640` ms (616000 ms, about 10.3 minutes), up to 3 attempts.

The second-stage `test.js` is **not** in this repository. Its behavior depends on attacker infrastructure that may already be down.

Decoded XOR artifacts: `.vscode`, `test.js`, `package.json`, `node_modules`, `/j/`, `/p`, `/keys`, `cd && npm i --silent`, `npm --prefix`, `install`, `node`.

### 2. Frontend credential / session exfiltration — `src/components/Utils/APIRequests.js`

Lines 8–201 hardcode every Axios call to `hxxps://capstone-casino-backend[.]onrender[.]com`. The local Express server in `server/` is never used by the UI.

Affected calls include:

| Lines | Method | Path | Data sent |
| --- | --- | --- | --- |
| 8–10, 26–28 | POST | `/transaction/add` | bet / game payload + Bearer token |
| 45–47 | POST | `/user/register` | username, email, password |
| 64–66 | POST | `/user/login` | username, password |
| 83–85, 94–96, 105–107, 188–190, 200–202 | GET | `/leaderboard/*` | leaderboard reads |
| 118–123 | GET | `/user` | Bearer token |
| 135–140 | GET | `/transaction/minigame/history/:id` | Bearer token |
| 152–157 | PUT | `/user/edit` | profile fields + Bearer token |
| 170–176 | GET | `/transaction/history/:game/:winOrLoss` | Bearer token |

Call sites include `src/main.jsx`, `src/components/LoginRegisterPage/LoginRegister.jsx`, cashier/leaderboard views, and the game components. Even `vite` without the Node server would still send credentials to that host if someone used the UI.

### 3. Local backend weaknesses (secondary)

These are not the dropper, but they are part of the delivered tree:

- `server/queries/userQueries.cjs` line 2: JWT secret defaults to `'12345'`.
- `server/queries/userQueries.cjs` lines 10–12: hardcoded admin emails.
- `server/seed.cjs` lines 38–48: seeds those same emails as admins with password `password`.
- `package.json` lists `request@^2.88.2` (deprecated HTTP client used by the dropper) and `fs@^0.0.1-security` (npm stub, not Node’s built-in `fs`).
- `server/index.cjs` line 28 leaves the DB connect call commented out; the UI never talks to this server anyway.

### 4. What was not found

- No `preinstall` / `postinstall` in the original `package.json`.
- No other obfuscated blobs in the remaining `.cjs` / `.js` / `.jsx` files (only `userRoutes.cjs` line 23 is a long hidden line).
- No wallet addresses, seed phrases, or browser-wallet hooks.
- No `.env` with secrets.

---

## Indicators of compromise (defanged)

**Network**

- `hxxps://capstone-casino-backend[.]onrender[.]com` (frontend API / credential sink)
- `hxxp://38[.]92[.]47[.]175:1244` (dropper C2, primary)
- `hxxp://45[.]43[.]11[.]199:1244` (dropper C2, fallback)
- Paths: `/s/ad76e54312f1`, `/j/<token>`, `/p`, `/keys`
- Campaign / stage id: `ad76e54312f1`

**Host artifacts if the dropper ran**

- `~/.vscode/test.js`
- `~/.vscode/package.json`
- `~/node_modules` created by a silent `npm install` in the home directory
- Node processes executing that `test.js`
- Outbound HTTP to port `1244` on the C2 IPs above

**Accounts / strings in the sample**

- `bemorrison16@gmail[.]com` (username `benmo`)
- `davidtoelle54@gmail[.]com` (username `david`)
- `josehumberto2002@gmail[.]com` (username `jose`)
- Original project URL: `hxxps://github[.]com/UpPro1/w3glpop`

The earlier `SECURITY_AUDIT_REPORT.md` listed `11.199.45.43` and `47.175.38.92`. Those dotted forms are **not** the runtime C2 addresses. The payload reshuffles the Base64 blobs before decoding; the live URLs are `38[.]92[.]47[.]175` and `45[.]43[.]11[.]199` on port `1244`.

---

## If you already ran this code

Assume the host is compromised.

1. Disconnect the machine from the network.
2. From a clean device, rotate passwords, API keys, SSH keys, cloud tokens, npm/GitHub tokens, and any secrets that lived on the infected machine or in its environment.
3. If you typed credentials into the casino UI, treat that username, email, and password as stolen. Change reuse of that password everywhere.
4. Check wallets and exchange sessions on that machine; the second stage is arbitrary JavaScript and can read local files even though this repo has no wallet clipper of its own.
5. Look for `~/.vscode/test.js`, unexpected `~/package.json` / `~/node_modules`, and outbound connections to the IOCs above.
6. Review shell history, launch agents, cron, and Node processes.
7. Prefer rebuild from a known-good OS image over “cleanup in place” if the dropper reached the second stage.
8. Report the Upwork job / client through [Upwork Trust & Safety](https://www.upwork.com/trust-safety).

---

## Research / education note

This archive is preserved so developers can recognize the “take-home repo” Upwork malware pattern: a plausible product, a two-command README, and a payload hidden after a real `module.exports`. Compare with the sister write-up in [upwork-scam-sol-marketplace](https://github.com/Paraguanads/upwork-scam-sol-marketplace).

Further technical notes: [SECURITY_AUDIT_REPORT.md](SECURITY_AUDIT_REPORT.md).

---

## Original (malicious) README, preserved for reference

The following is the attacker’s original README, including the install/run instructions. It is **not** safe to follow. A copy also lives at [docs/original-README.md](docs/original-README.md).

---

# 🎰 W3GLPop  
*A relaxing and fun Web3-ready game platform built with MERN*

W3GLPop is an entertainment-focused gaming platform designed to give users a smooth, joyful experience.  
While the current product is built on traditional Web2 technologies, the platform is actively evolving toward a fully on-chain Web3 ecosystem.

## 📁 Project Structure  
```
w3glpop/
 ├── public/         # React frontend
 ├── server/         # Node / Express backend
 ├── src/            # source code
 └── readme/         # Specs, design notes, roadmap
```

---

## 🛠 Setup
```
npm install
npm run dev
```

---

## 🚀 Features
W3GLPop currently includes a set of classic, fast-paced mini-games:

### 🎡 Roulette
- Smooth spinning animation  
- Player-friendly UI  
- Fair pseudo-random outcome system  

### 🎰 Slot Machine
- Multi-reel animated slot system  
- Symbol combinations, win multipliers, and bonus rounds  
- Configurable RTP logic  

### ♠️ Blackjack
- Standard 52-card deck logic  
- Hit / Stand / Double / Split actions  
- Dealer AI with configurable rules   

---

## 🔧 Technology Stack
W3GLPop is built with the **MERN Stack**:

- **MongoDB** — Player data, game sessions, leaderboards (SQLite-now)
- **Express.js** — Backend routing and game logic API  
- **React.js** — Frontend interface for all game screens  
- **Node.js** — Scalable backend powering real-time game flows  

---

## 🧩 Game Logic (Overview)

### 🎡 Roulette Logic
- Implements wheel sectors and probability distribution  
- Generates outcomes using server-side RNG  
- Includes bet types (red/black, odd/even, straight, split, corner, etc.)

### 🎰 Slot Machine Logic
- Reel strips stored in backend  
- Symbol weighting defines win frequency  
- Payline evaluation executed after each spin  
- Bonus events triggered on special symbol combinations  

### ♠️ Blackjack Logic
- Card deck generated each round  
- Dealer AI follows “Hit until 17” rules (configurable)  
- Natural blackjack detection  
- Bust / push / win resolution  

---

## Game Expansion  
- Crash game (probability curve engine)  
- Mine game (random grid generator)  
- Video Poker  
- Card Slide  
- Daily quests & reward system
