# HashVault — Hash Decryptor Website

A full-stack hash cracking tool with a SQLite database and dark terminal aesthetic.

## Requirements

- **Node.js 22+** (uses built-in `node:sqlite` and `node:http` — no npm installs needed)

## Quick Start

```bash
cd hashcracker
node server.js
```

Then open **http://localhost:3000** in your browser.

---

## Features

### Frontend (index.html)
- Dark terminal UI with scanline effect
- Auto-detects hash type (MD5, SHA-1, SHA-256, SHA-512, NTLM, bcrypt)
- Three attack modes: wordlist, brute force, verify
- Live output log + progress indicator
- Full navigation: Crack · History · Known Hashes · Wordlist · Stats

### Backend (server.js)
- Pure Node.js 22 — zero dependencies
- SQLite database (`hashes.db`) auto-created on first run
- REST API:
  - `POST /api/crack` — run wordlist, brute, or verify attack
  - `GET  /api/history` — crack attempt log (last 100)
  - `GET  /api/known` — cached cracked hashes
  - `GET  /api/wordlist` — full word list
  - `POST /api/wordlist/add` — add words `{ words: ["w1","w2"] }`
  - `GET  /api/stats` — aggregate stats
  - `DELETE /api/history` — clear history

### Database (hashes.db — auto-created)
Three tables:
- `crack_history` — every attempt with result, method, timing
- `known_hashes` — cache of cracked hashes for instant re-lookup
- `wordlist` — dictionary (~100 common passwords pre-seeded)

## Supported Algorithms
| Hash | Length | Note |
|------|--------|------|
| MD5  | 32 hex | Also covers NTLM (same length) |
| SHA-1 | 40 hex | |
| SHA-256 | 64 hex | |
| SHA-512 | 128 hex | |
| NTLM | 32 hex | UTF-16LE MD4 |
| bcrypt | $2b$... | Verify-only (one-way) |

## Tips
- Cracked hashes are cached in `known_hashes` — repeat queries return instantly
- Add your own words in the **Wordlist** tab to improve hit rate
- Brute force is fast for digits/short strings, slow beyond length 5 on a-z+0-9
- The `hashes.db` file persists between runs
