#!/usr/bin/env node
/*
  Máy chủ đồng bộ cho "Bảng thành tích các trung đội".
  - Không cần cài thêm gói nào, chỉ cần Node.js 16 trở lên.
  - Chạy:   node server.js            (mặc định cổng 8080, đổi bằng PORT=3000 node server.js)
  - Mở trang bằng địa chỉ in ra màn hình, ví dụ http://192.168.1.10:8080, trên cả máy tính lẫn điện thoại
    cùng mạng Wi-Fi. Đăng nhập cùng một tên và mật khẩu là hai thiết bị dùng chung dữ liệu.
  - Máy chủ chỉ lưu bản dữ liệu đã được mã hóa ngay trên thiết bị. Dữ liệu nằm trong file du-lieu-dong-bo.json.
  - Đặt file này cùng thư mục với index.html (và manifest.webmanifest, sw.js nếu có).
*/
const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');

const PORT = +process.env.PORT || 8080;
const DIR = __dirname;
const DB_FILE = path.join(DIR, 'du-lieu-dong-bo.json');
const MAX_BODY = 8 * 1024 * 1024;
const STATIC = { '.html': 'text/html; charset=utf-8', '.webmanifest': 'application/manifest+json', '.js': 'text/javascript; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };
const PUBLIC_FILES = new Set(['index.html', 'manifest.webmanifest', 'sw.js', 'icon.png', 'apple-touch-icon.png', 'icon-192.png', 'icon-512.png', 'favicon.ico', 'icon.svg']);

let db = {};
try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch (e) { db = {}; }
let writing = false, dirty = false;
function persist() {
  if (writing) { dirty = true; return; }
  writing = true;
  fs.writeFile(DB_FILE + '.tmp', JSON.stringify(db), err => {
    if (!err) { try { fs.renameSync(DB_FILE + '.tmp', DB_FILE); } catch (e) { console.error('Không ghi được dữ liệu:', e.message); } }
    else console.error('Không ghi được dữ liệu:', err.message);
    writing = false; if (dirty) { dirty = false; persist(); }
  });
}

function send(res, code, body, type) {
  res.writeHead(code, { 'Content-Type': type || 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}

const server = http.createServer((req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, PUT, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('X-Bttd-Server', '1');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  let pathname;
  try { pathname = decodeURIComponent(new URL(req.url, 'http://x').pathname); } catch (e) { return send(res, 400, '{"error":"bad url"}'); }

  const m = /^\/rooms\/([0-9a-f]{64}|ping)\.json$/.exec(pathname);
  if (m) {
    const id = m[1];
    if (req.method === 'GET') return send(res, 200, JSON.stringify(id === 'ping' ? null : (db[id] || null)));
    if (req.method === 'PUT' && id !== 'ping') {
      const chunks = []; let size = 0, dead = false;
      req.on('data', c => { size += c.length; if (size > MAX_BODY) { dead = true; send(res, 413, '{"error":"too large"}'); req.destroy(); } else chunks.push(c); });
      req.on('end', () => {
        if (dead) return;
        let obj; try { obj = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (e) { return send(res, 400, '{"error":"bad json"}'); }
        if (!obj || typeof obj.iv !== 'string' || typeof obj.ct !== 'string' || typeof obj.mac !== 'string') return send(res, 400, '{"error":"bad blob"}');
        db[id] = { v: 1, iv: obj.iv, ct: obj.ct, mac: obj.mac };
        persist(); send(res, 200, '{"ok":true}');
      });
      return;
    }
    return send(res, 405, '{"error":"method"}');
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, '{"error":"method"}');
  const name = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  if (!PUBLIC_FILES.has(name)) return send(res, 404, 'Không tìm thấy', 'text/plain; charset=utf-8');
  fs.readFile(path.join(DIR, name), (err, data) => {
    if (err) return send(res, 404, 'Không tìm thấy', 'text/plain; charset=utf-8');
    res.writeHead(200, { 'Content-Type': STATIC[path.extname(name)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    res.end(req.method === 'HEAD' ? undefined : data);
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('Máy chủ đồng bộ đang chạy. Mở một trong các địa chỉ sau:');
  console.log('  Trên máy này:     http://localhost:' + PORT);
  Object.values(os.networkInterfaces()).flat().filter(i => i && i.family === 'IPv4' && !i.internal)
    .forEach(i => console.log('  Trên điện thoại:  http://' + i.address + ':' + PORT + '   (cùng mạng Wi-Fi)'));
  console.log('Dừng máy chủ bằng Ctrl+C. Dữ liệu lưu trong: ' + DB_FILE);
});
