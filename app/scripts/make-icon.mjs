// Generates the 1024x1024 source app icon (no dependencies). Run: node scripts/make-icon.mjs
import { deflateSync } from 'node:zlib';
import { writeFileSync, mkdirSync } from 'node:fs';

const S = 1024;
const px = Buffer.alloc(S * S * 4);
const bg = [17, 16, 14], gold = [207, 174, 114];

// signed distance to a rounded rectangle centred at c with half-size h and radius r
const rr = (x, y, c, h, r) => {
  const qx = Math.abs(x - c) - h + r, qy = Math.abs(y - c) - h + r;
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - r;
};
const cov = d => Math.min(1, Math.max(0, 0.5 - d)); // 1px anti-aliasing

for (let y = 0; y < S; y++) for (let x = 0; x < S; x++) {
  const i = (y * S + x) * 4;
  const plate = cov(rr(x + 0.5, y + 0.5, S / 2, 470, 210));
  const outer = rr(x + 0.5, y + 0.5, S / 2, 250, 64);
  const ring = cov(Math.abs(outer + 20) - 20);           // 40px ring
  const core = cov(rr(x + 0.5, y + 0.5, S / 2, 120, 22)); // solid inner square
  const g = Math.max(ring, core);
  for (let k = 0; k < 3; k++) px[i + k] = Math.round(bg[k] * (1 - g) + gold[k] * g);
  px[i + 3] = Math.round(255 * plate);
}

const crcT = new Uint32Array(256).map((_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc = b => { let c = ~0; for (const v of b) c = crcT[(c ^ v) & 255] ^ (c >>> 8); return (~c) >>> 0; };
const chunk = (t, d) => { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t), d]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([l, td, c]); };
const raw = Buffer.alloc(S * (S * 4 + 1));
for (let y = 0; y < S; y++) { raw[y * (S * 4 + 1)] = 0; px.copy(raw, y * (S * 4 + 1) + 1, y * S * 4, (y + 1) * S * 4); }
const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(S, 0); ihdr.writeUInt32BE(S, 4); ihdr[8] = 8; ihdr[9] = 6;
mkdirSync('src-tauri/icons', { recursive: true });
writeFileSync('src-tauri/icons/source.png', Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0))]));
console.log('wrote src-tauri/icons/source.png');
