'use strict';
/* Generates BamBoost tray/app icons as PNGs using only Node's built-in
   zlib — no image tools needed. Draws a dark rounded square with a cyan
   ring and a lightning bolt, matching the Nebula Dark brand. */
const zlib = require('zlib');
const fs = require('fs');
const path = require('path');

function crc32(buf) {
  let table = crc32.table;
  if (!table) {
    table = crc32.table = new Int32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      table[n] = c;
    }
  }
  let c = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) c = table[(c ^ buf[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function png(width, height, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0); ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  const raw = Buffer.alloc((width * 4 + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (width * 4 + 1)] = 0;
    rgba.copy(raw, y * (width * 4 + 1) + 1, y * width * 4, (y + 1) * width * 4);
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
    chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(raw)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

// Draw: dark bg, cyan ring, purple glow corner, cyan lightning bolt.
function draw(size) {
  const px = Buffer.alloc(size * size * 4);
  const set = (x, y, r, g, b, a) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    const i = (y * size + x) * 4;
    px[i] = r; px[i + 1] = g; px[i + 2] = b; px[i + 3] = a;
  };
  const cx = size / 2, cy = size / 2, R = size * 0.46;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const dx = (x - cx) / R, dy = (y - cy) / R;
      const d = Math.sqrt(dx * dx + dy * dy);
      if (d > 1) continue;
      // dark disc with subtle purple tint top-right
      let r = 12, g = 16, b = 24;
      const glow = Math.max(0, 1 - Math.hypot(x - size * 0.78, y - size * 0.2) / (size * 0.5));
      r += Math.round(glow * 60); g += Math.round(glow * 30); b += Math.round(glow * 120);
      // cyan ring
      if (d > 0.86 && d <= 1) { r = 0; g = 217; b = 255; }
      set(x, y, r, g, b, 255);
    }
  }
  // Lightning bolt (polygon, cyan-white)
  const bolt = (x, y) => {
    const bx = x / size, by = y / size;
    // bolt shape in unit space: top-right down to bottom-left zigzag
    const inBolt = (px_, py_) => {
      // two triangles forming a bolt
      const t1 = py_ >= 0.16 && py_ <= 0.52 && px_ >= 0.52 - (py_ - 0.16) * 0.55 && px_ <= 0.72 - (py_ - 0.16) * 0.55;
      const t2 = py_ >= 0.48 && py_ <= 0.86 && px_ >= 0.30 + (py_ - 0.48) * 0.55 && px_ <= 0.52 + (py_ - 0.48) * 0.55;
      return t1 || t2;
    };
    return inBolt(bx, by);
  };
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (bolt(x, y)) set(x, y, 0, 217, 255, 255);
    }
  }
  return px;
}

const outDir = path.join(__dirname, '..', 'assets');
fs.mkdirSync(outDir, { recursive: true });
for (const size of [16, 32, 256]) {
  fs.writeFileSync(path.join(outDir, `icon-${size}.png`), png(size, size, draw(size)));
  console.log('wrote', path.join(outDir, `icon-${size}.png`));
}
