// Hash Decryptor — server.js
// Run: node server.js
// Requires: Node 22+ (uses built-in node:sqlite and node:http)

import { DatabaseSync } from 'node:sqlite';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 3000;

// ── Database setup ─────────────────────────────────────────────────────────────
const db = new DatabaseSync('./hashes.db');

db.exec(`
  CREATE TABLE IF NOT EXISTS crack_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    hash       TEXT NOT NULL,
    hash_type  TEXT,
    plaintext  TEXT,
    algorithm  TEXT,
    method     TEXT,
    status     TEXT NOT NULL,
    tried_count INTEGER DEFAULT 0,
    cracked_at TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS known_hashes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    hash      TEXT NOT NULL UNIQUE,
    plaintext TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    source    TEXT DEFAULT 'manual',
    added_at  TEXT DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS wordlist (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    word TEXT NOT NULL UNIQUE
  );
`);

// Seed wordlist if empty
const wlCount = db.prepare('SELECT COUNT(*) as c FROM wordlist').get();
if (wlCount.c === 0) {
  const words = [
    'password','123456','12345678','qwerty','abc123','monkey','letmein','trustno1',
    'dragon','baseball','iloveyou','master','sunshine','ashley','bailey','passw0rd',
    'shadow','123123','654321','superman','qazwsx','michael','football','password1',
    'batman','admin','welcome','login','hello','charlie','donald','password123',
    'qwerty123','1q2w3e4r','test','pass','1234','0000','1111','secret','root',
    'toor','linux','windows','letmein1','starwars','princess','solo','security',
    'pepper','cheese','beer','summer','winter','spring','jesus','love','sexy',
    'money','hunter','access','matrix','hockey','ranger','flower','george',
    'jordan','harley','school','maggie','zxcvbn','computer','internet',
    '1234567890','qwertyuiop','mustang','maverick','thunder','cookie','buster',
    'soccer','golfer','chelsea','yankees','corvette','hockey','ranger','wizard',
    'ginger','tigger','killer','smokey','silver','orange','purple','yellow',
    'tomcat','falcon','gordon','harvey','johnny','midnight','andrew','thomas',
    'joshua','william','jessica','daniel','andrew','andrea','heather','robert',
    'matthew','zachary','jennifer','amanda','jessica','melissa','stephanie',
    'samantha','crystal','amanda','brittany','megan','taylor','courtney','rachel'
  ];
  const ins = db.prepare('INSERT OR IGNORE INTO wordlist (word) VALUES (?)');
  for (const w of words) ins.run(w);
}

// ── Hash helpers ───────────────────────────────────────────────────────────────
function hashSync(algo, text) {
  if (algo === 'md5')    return crypto.createHash('md5').update(text).digest('hex');
  if (algo === 'sha1')   return crypto.createHash('sha1').update(text).digest('hex');
  if (algo === 'sha256') return crypto.createHash('sha256').update(text).digest('hex');
  if (algo === 'sha512') return crypto.createHash('sha512').update(text).digest('hex');
  if (algo === 'ntlm') {
    const buf = Buffer.from(text, 'utf16le');
    return crypto.createHash('md4').update(buf).digest('hex');
  }
  return null;
}

function detectAlgos(hash) {
  if (/^\$2[aby]\$/.test(hash)) return ['bcrypt'];
  if (/^[a-fA-F0-9]+$/.test(hash)) {
    const l = hash.length;
    if (l === 32) return ['md5', 'ntlm'];
    if (l === 40) return ['sha1'];
    if (l === 64) return ['sha256'];
    if (l === 128) return ['sha512'];
  }
  return ['md5', 'sha1', 'sha256'];
}

function detectHashType(hash) {
  if (/^\$2[aby]\$/.test(hash)) return 'bcrypt';
  if (/^[a-fA-F0-9]+$/.test(hash)) {
    const l = hash.length;
    if (l === 32) return 'MD5 / NTLM';
    if (l === 40) return 'SHA-1';
    if (l === 64) return 'SHA-256';
    if (l === 128) return 'SHA-512';
  }
  return 'unknown';
}

// ── Route handlers ─────────────────────────────────────────────────────────────
function handleCrack(body, res) {
  const { hash, mode, customWords = [], charset = 'alphanum', maxLen = 4, forceAlgo } = body;
  if (!hash) return jsonError(res, 'No hash provided');

  const target = hash.trim().toLowerCase();
  const algos = forceAlgo && forceAlgo !== 'auto' ? [forceAlgo] : detectAlgos(target);
  const hashType = detectHashType(target);

  // Check known_hashes table first (cache)
  const cached = db.prepare('SELECT * FROM known_hashes WHERE hash = ?').get(target);
  if (cached) {
    db.prepare(`INSERT INTO crack_history (hash,hash_type,plaintext,algorithm,method,status,tried_count)
      VALUES (?,?,?,?,?,?,?)`).run(target, hashType, cached.plaintext, cached.algorithm, 'cache', 'cracked', 0);
    return json(res, { status: 'cracked', plaintext: cached.plaintext, algorithm: cached.algorithm, method: 'cache (db)', tried: 0 });
  }

  if (target.startsWith('$2')) {
    db.prepare(`INSERT INTO crack_history (hash,hash_type,method,status) VALUES (?,?,?,?)`)
      .run(target, 'bcrypt', mode, 'unsupported');
    return json(res, { status: 'unsupported', message: 'bcrypt is one-way; use verify mode' });
  }

  if (mode === 'wordlist') {
    const dbWords = db.prepare('SELECT word FROM wordlist').all().map(r => r.word);
    const words = [...new Set([...customWords, ...dbWords])];
    let tried = 0;
    for (const w of words) {
      for (const algo of algos) {
        const h = hashSync(algo, w);
        if (h && h === target) {
          db.prepare('INSERT OR IGNORE INTO known_hashes (hash,plaintext,algorithm,source) VALUES (?,?,?,?)')
            .run(target, w, algo, 'wordlist');
          db.prepare(`INSERT INTO crack_history (hash,hash_type,plaintext,algorithm,method,status,tried_count)
            VALUES (?,?,?,?,?,?,?)`).run(target, hashType, w, algo, 'wordlist', 'cracked', tried);
          return json(res, { status: 'cracked', plaintext: w, algorithm: algo, method: 'wordlist', tried });
        }
      }
      tried++;
    }
    db.prepare(`INSERT INTO crack_history (hash,hash_type,method,status,tried_count) VALUES (?,?,?,?,?)`)
      .run(target, hashType, 'wordlist', 'failed', tried);
    return json(res, { status: 'not_found', tried, method: 'wordlist' });
  }

  if (mode === 'brute') {
    const CHARSETS = {
      digits: '0123456789',
      lower: 'abcdefghijklmnopqrstuvwxyz',
      upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
      alphanum: 'abcdefghijklmnopqrstuvwxyz0123456789',
      all: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    };
    const chars = CHARSETS[charset] || CHARSETS.alphanum;
    const max = Math.min(parseInt(maxLen) || 4, 6);
    let tried = 0;

    function bruteLevel(len) {
      const indices = new Array(len).fill(0);
      while (true) {
        const candidate = indices.map(i => chars[i]).join('');
        for (const algo of algos) {
          const h = hashSync(algo, candidate);
          if (h && h === target) return { candidate, algo };
        }
        tried++;
        let pos = len - 1;
        while (pos >= 0) {
          indices[pos]++;
          if (indices[pos] < chars.length) break;
          indices[pos] = 0;
          pos--;
        }
        if (pos < 0) break;
      }
      return null;
    }

    for (let l = 1; l <= max; l++) {
      const found = bruteLevel(l);
      if (found) {
        db.prepare('INSERT OR IGNORE INTO known_hashes (hash,plaintext,algorithm,source) VALUES (?,?,?,?)')
          .run(target, found.candidate, found.algo, 'brute');
        db.prepare(`INSERT INTO crack_history (hash,hash_type,plaintext,algorithm,method,status,tried_count)
          VALUES (?,?,?,?,?,?,?)`).run(target, hashType, found.candidate, found.algo, 'brute', 'cracked', tried);
        return json(res, { status: 'cracked', plaintext: found.candidate, algorithm: found.algo, method: 'brute force', tried });
      }
    }
    db.prepare(`INSERT INTO crack_history (hash,hash_type,method,status,tried_count) VALUES (?,?,?,?,?)`)
      .run(target, hashType, 'brute', 'failed', tried);
    return json(res, { status: 'not_found', tried, method: 'brute force' });
  }

  if (mode === 'verify') {
    const { plaintext, algorithm = 'sha256' } = body;
    if (!plaintext) return jsonError(res, 'No plaintext provided');
    const computed = hashSync(algorithm, plaintext);
    const match = computed && computed === target;
    if (match) {
      db.prepare('INSERT OR IGNORE INTO known_hashes (hash,plaintext,algorithm,source) VALUES (?,?,?,?)')
        .run(target, plaintext, algorithm, 'verify');
    }
    db.prepare(`INSERT INTO crack_history (hash,hash_type,plaintext,algorithm,method,status,tried_count)
      VALUES (?,?,?,?,?,?,?)`).run(target, hashType, plaintext, algorithm, 'verify', match ? 'cracked' : 'failed', 1);
    return json(res, { status: match ? 'match' : 'no_match', computed, match, algorithm, plaintext });
  }

  jsonError(res, 'Unknown mode');
}

function handleHistory(res) {
  const rows = db.prepare('SELECT * FROM crack_history ORDER BY id DESC LIMIT 100').all();
  json(res, rows);
}

function handleKnown(res) {
  const rows = db.prepare('SELECT * FROM known_hashes ORDER BY id DESC LIMIT 200').all();
  json(res, rows);
}

function handleWordlistGet(res) {
  const rows = db.prepare('SELECT word FROM wordlist ORDER BY word').all();
  json(res, rows.map(r => r.word));
}

function handleWordlistAdd(body, res) {
  const { words } = body;
  if (!words || !Array.isArray(words)) return jsonError(res, 'words array required');
  const ins = db.prepare('INSERT OR IGNORE INTO wordlist (word) VALUES (?)');
  let added = 0;
  for (const w of words) {
    try { ins.run(String(w).trim()); added++; } catch {}
  }
  json(res, { added });
}

function handleStats(res) {
  const total   = db.prepare('SELECT COUNT(*) as c FROM crack_history').get().c;
  const cracked = db.prepare("SELECT COUNT(*) as c FROM crack_history WHERE status='cracked'").get().c;
  const failed  = db.prepare("SELECT COUNT(*) as c FROM crack_history WHERE status='failed'").get().c;
  const known   = db.prepare('SELECT COUNT(*) as c FROM known_hashes').get().c;
  const wl      = db.prepare('SELECT COUNT(*) as c FROM wordlist').get().c;
  const byAlgo  = db.prepare("SELECT algorithm, COUNT(*) as c FROM crack_history WHERE algorithm IS NOT NULL GROUP BY algorithm").all();
  const byMethod= db.prepare("SELECT method, COUNT(*) as c FROM crack_history GROUP BY method").all();
  const recent  = db.prepare("SELECT * FROM crack_history ORDER BY id DESC LIMIT 5").all();
  json(res, { total, cracked, failed, known, wordlist: wl, byAlgo, byMethod, recent });
}

function handleDeleteHistory(res) {
  db.exec('DELETE FROM crack_history');
  json(res, { ok: true });
}

// ── HTTP helpers ───────────────────────────────────────────────────────────────
function json(res, data, code = 200) {
  res.writeHead(code, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
  res.end(JSON.stringify(data));
}
function jsonError(res, msg, code = 400) {
  json(res, { error: msg }, code);
}
function serveFile(res, filePath, contentType) {
  try {
    const data = fs.readFileSync(filePath);
    res.writeHead(200, { 'Content-Type': contentType });
    res.end(data);
  } catch {
    res.writeHead(404); res.end('Not found');
  }
}

// ── Server ─────────────────────────────────────────────────────────────────────
const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://localhost`);
  const pathname = url.pathname;

  if (req.method === 'OPTIONS') {
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,DELETE', 'Access-Control-Allow-Headers': 'Content-Type' });
    return res.end();
  }

  if (req.method === 'GET') {
    if (pathname === '/' || pathname === '/index.html') return serveFile(res, path.join(__dirname, 'index.html'), 'text/html');
    if (pathname === '/api/history')  return handleHistory(res);
    if (pathname === '/api/known')    return handleKnown(res);
    if (pathname === '/api/wordlist') return handleWordlistGet(res);
    if (pathname === '/api/stats')    return handleStats(res);
    res.writeHead(404); return res.end('Not found');
  }

  if (req.method === 'DELETE') {
    if (pathname === '/api/history') return handleDeleteHistory(res);
    res.writeHead(404); return res.end('Not found');
  }

  if (req.method === 'POST') {
    let body = '';
    req.on('data', d => body += d);
    req.on('end', () => {
      try { body = JSON.parse(body || '{}'); } catch { body = {}; }
      if (pathname === '/api/crack')         return handleCrack(body, res);
      if (pathname === '/api/wordlist/add')  return handleWordlistAdd(body, res);
      res.writeHead(404); res.end('Not found');
    });
    return;
  }

  res.writeHead(405); res.end('Method not allowed');
});

server.listen(PORT, () => {
  console.log(`\n🔓 Hash Decryptor running at http://localhost:${PORT}\n`);
  console.log(`   Database: hashes.db`);
  console.log(`   Press Ctrl+C to stop\n`);
});
