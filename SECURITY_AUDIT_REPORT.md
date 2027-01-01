# Security Audit Report — W3GLPop (Upwork fake job offer)

**Status:** CRITICAL — MALWARE  
**Analysis:** static / read-only (no install, no execution of repository code)  
**Original upstream named in earlier notes:** `hxxps://github[.]com/UpPro1/w3glpop`

This file is the technical companion to the warning in `README.md`. IOCs are defanged.

---

## Executive summary

The repository is a malware delivery kit disguised as a MERN casino. Two independent abuse paths exist:

1. **Host compromise:** obfuscated dropper in `server/routes/userRoutes.cjs` line 23, executed when the Express server loads that route module (`npm run dev` / `nodemon server/index.cjs`).
2. **Credential theft:** `src/components/Utils/APIRequests.js` sends every UI API call, including register and login, to `hxxps://capstone-casino-backend[.]onrender[.]com`.

Do not run this code. Malicious sources are retained as evidence. See `README.md` for handling advice.

---

## Dropper location and trigger

| Item | Location |
| --- | --- |
| Payload | `server/routes/userRoutes.cjs` **line 23**, after `module.exports = router;` and a long tab pad |
| Loader | `server/index.cjs` line 9 `require('./routes/userRoutes.cjs')` |
| Original start script | `package.json` `"dev": "concurrently \"nodemon server/index.cjs\" vite"` |
| Original `postinstall` | none |

Legitimate route code is lines 1–22. Line 23 is ~6200 characters.

---

## Obfuscation

- String array + rotation (`a0` / `a1`, target `0x92692`)
- Base64 with a one-character prefix (`c = s => Buffer.from(s.slice(1), 'base64').toString('utf8')`)
- Plain Base64 helper `m`
- XOR decoder `g` with key `[0x70, 0xa0, 0x89, 0x48]`
- Dynamic requires: `os`, `fs`, `request`, `path`, `node:process`, `child_process.exec`
- Anti-tamper wrappers `Q` and `O`
- C2 material stored as Base64 blobs `NDcuMTc1MzguOTIu====` and `MTEuMTk5NDUuNDMu====`, then **character-shuffled** before decode

A naive Base64 decode of those blobs yields `47.17538.92.` and `11.19945.43.` — **not** the addresses the malware contacts. After the shuffle in function `C`:

- primary: `38[.]92[.]47[.]175:1244`
- fallback: `45[.]43[.]11[.]199:1244`

---

## Dropper behavior (decoded)

1. Collect `homedir`, `hostname`, `platform`, `userInfo`.
2. `GET {c2}/s/ad76e54312f1` (primary, then fallback).
3. If the body starts with `ZT3`, decode the rest, split on `,`, set working C2 to `hxxp://<first>:1244` and token `v` to the second field.
4. `POST {c2}/keys` with `ts`, `type`, `hid`, `ss`, `cc`. On Darwin, `hid` is `hostname+username`.
5. Ensure `~/.vscode/`.
6. `GET {c2}/j/{v}` → write `~/.vscode/test.js`.
7. `GET {c2}/p` → write `~/.vscode/package.json`.
8. `cd "<home>" && npm i --silent` (or `npm --prefix "<home>" install`).
9. `node "<home>/.vscode/test.js"` with `windowsHide: true`.
10. Retry timer: 616000 ms, fewer than 3 loops.

Second-stage source is not shipped in this repo.

XOR-decoded strings include: `.vscode`, `test.js`, `package.json`, `node_modules`, `/j/`, `/p`, `cd`, `&& npm i --silent`, `npm --prefix`, `install`, `node`.

---

## Frontend exfiltration

`src/components/Utils/APIRequests.js` lines 8–201. Base URL:

`hxxps://capstone-casino-backend[.]onrender[.]com`

Register (`/user/register`) and login (`/user/login`) transmit credentials. Authenticated routes attach the session Bearer token. The React app never points at the local Express server.

---

## Other notable sample data

- JWT default `'12345'` — `server/queries/userQueries.cjs` line 2
- Hardcoded admin emails — same file lines 10–12
- Seed users and password `password` — `server/seed.cjs` lines 38–48
- Evidence DB `mydatabase.db` — table `users`, three admin rows matching those emails
- Dependencies used by the dropper: `request`, Node `fs` / `os` / `path` / `child_process`
- No `.env` file in the archive
- No wallet addresses identified

---

## IOCs (defanged)

**Network**

- `hxxps://capstone-casino-backend[.]onrender[.]com`
- `hxxp://38[.]92[.]47[.]175:1244/s/ad76e54312f1`
- `hxxp://45[.]43[.]11[.]199:1244/s/ad76e54312f1`
- `{c2}/j/<token>`, `{c2}/p`, `{c2}/keys`
- Campaign id `ad76e54312f1`

**Host**

- `~/.vscode/test.js`
- `~/.vscode/package.json`
- silent npm install rooted at the user home directory

**Identity strings**

- `bemorrison16@gmail[.]com`
- `davidtoelle54@gmail[.]com`
- `josehumberto2002@gmail[.]com`

---

## Original npm scripts (neutralized in this archive)

```
dev:     concurrently "nodemon server/index.cjs" vite
server:  node dist/index.cjs
seed:    node server/seed.cjs
build:   node esbuild.config.cjs && vite build
lint:    eslint . --ext js,jsx --report-unused-disable-directives --max-warnings 0
preview: vite preview
```

Current `package.json` scripts print a security warning and exit 1. Original values are kept under `_original_scripts`.

---

## Conclusion

This is a developer-targeted malware sample from a fake Upwork engagement. Running the documented setup starts a dropper; using the UI leaks credentials. Preserve the files for research. Do not execute them.
