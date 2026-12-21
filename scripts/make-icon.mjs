// 生成 1024x1024 应用图标（纯 Node，无第三方依赖，zlib 内置）。
// 产出 src-tauri/icons/app.png，随后用 `npm run tauri icon` 生成全平台图标。
// 设计：深色圆角底 + 荧光青电子轨道（原子意象），中央核。
import { deflateSync } from "node:zlib";
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SIZE = 1024;
const px = new Uint8Array(SIZE * SIZE * 4);

const put = (x, y, r, g, b, a) => {
  const i = (y * SIZE + x) * 4;
  px[i] = Math.min(255, Math.max(0, r | 0));
  px[i + 1] = Math.min(255, Math.max(0, g | 0));
  px[i + 2] = Math.min(255, Math.max(0, b | 0));
  px[i + 3] = Math.min(255, Math.max(0, a | 0));
};

const dist = (x, y, cx, cy) => Math.hypot(x - cx, y - cy);
// 超椭圆圆角矩形 SDF（负值在内部）
const roundedRectSDF = (x, y, halfW, halfH, r) => {
  const qx = Math.abs(x) - halfW + r;
  const qy = Math.abs(y) - halfH + r;
  return Math.min(Math.max(qx, qy), 0) + Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) - r;
};

const C = SIZE / 2;
// 配色：深海军蓝底 -> 深靛，青色轨道，亮青核
const bgTop = [24, 28, 48];
const bgBottom = [12, 14, 30];
const orbit = [56, 224, 255];
const orbitDim = [38, 132, 196];
const nucleus = [122, 240, 255];

for (let y = 0; y < SIZE; y++) {
  for (let x = 0; x < SIZE; x++) {
    // 坐标系：中心为原点，y 向下
    const cx = x - C;
    const cy = y - C;

    // ---- 圆角底板（抗锯齿 1.2px）----
    const sdf = roundedRectSDF(cx, cy, C - 36, C - 36, 190);
    const bgAlpha = Math.min(1, Math.max(0, 0.5 - sdf / 1.2));
    if (bgAlpha <= 0) continue;

    // 底板渐变 + 轻微中心提亮
    const grad = (y / SIZE);
    let r = bgTop[0] + (bgBottom[0] - bgTop[0]) * grad;
    let g = bgTop[1] + (bgBottom[1] - bgTop[1]) * grad;
    let b = bgTop[2] + (bgBottom[2] - bgTop[2]) * grad;
    const centerGlow = Math.max(0, 1 - dist(x, y, C, C) / 620);
    r += 10 * centerGlow;
    g += 16 * centerGlow;
    b += 26 * centerGlow;

    // ---- 两条椭圆轨道（旋转 ±30°），线宽 ~14px，荧光边缘 ----
    for (const angleDeg of [30, -30]) {
      const a = (angleDeg * Math.PI) / 180;
      const ca = Math.cos(a);
      const sa = Math.sin(a);
      // 椭圆旋转到本地坐标
      const lx = cx * ca + cy * sa;
      const ly = -cx * sa + cy * ca;
      const rx = 330;
      const ry = 132;
      const e = Math.hypot(lx / rx, ly / ry); // 归一化椭圆距离（≈1 在轨道上）
      const d = (e - 1) * ((rx * ry) / Math.hypot(ry * (lx / rx), rx * (ly / ry))); // 近似像素距离
      const w = 13;
      if (Math.abs(d) < w + 2) {
        const core = Math.max(0, 1 - Math.abs(d) / w);
        const glow = Math.max(0, 1 - Math.abs(d) / (w + 2));
        const mix = core * core;
        r = r * (1 - mix) + orbit[0] * mix;
        g = g * (1 - mix) + orbit[1] * mix;
        b = b * (1 - mix) + orbit[2] * mix;
        // 外侧泛光
        const halo = glow * 0.25;
        r += orbitDim[0] * halo;
        g += orbitDim[1] * halo;
        b += orbitDim[2] * halo;
      }
    }

    // ---- 电子：3 颗，位于轨道参数角处 ----
    const electrons = [
      { ang: 200, tilt: 30 },
      { ang: 20, tilt: -30 },
      { ang: 320, tilt: -30 },
    ];
    for (const el of electrons) {
      const a = (el.tilt * Math.PI) / 180;
      const ca = Math.cos(a);
      const sa = Math.sin(a);
      const lx = cx * ca + cy * sa;
      const ly = -cx * sa + cy * ca;
      const ex = 330 * Math.cos((el.ang * Math.PI) / 180);
      const ey = 132 * Math.sin((el.ang * Math.PI) / 180);
      const dd = Math.hypot(lx - ex, ly - ey);
      if (dd < 46) {
        const core = Math.max(0, 1 - dd / 30);
        const mix = core * core;
        r = r * (1 - mix) + 255 * mix;
        g = g * (1 - mix) + 255 * mix;
        b = b * (1 - mix) + 255 * mix;
        const halo = Math.max(0, 1 - dd / 46) * 0.35;
        r += 120 * halo;
        g += 240 * halo;
        b += 255 * halo;
      }
    }

    // ---- 中心核：实心亮点 + 光晕 ----
    const nd = dist(x, y, C, C);
    if (nd < 120) {
      const core = Math.max(0, 1 - nd / 74);
      const mix = core * core;
      r = r * (1 - mix) + nucleus[0] * mix;
      g = g * (1 - mix) + nucleus[1] * mix;
      b = b * (1 - mix) + nucleus[2] * mix;
    }

    put(x, y, r, g, b, bgAlpha * 255);
  }
}

// ---- PNG 编码（RGBA8，非交错）----
const raw = Buffer.alloc(SIZE * (SIZE * 4 + 1));
for (let y = 0; y < SIZE; y++) {
  raw[y * (SIZE * 4 + 1)] = 0; // filter: None
  Buffer.from(px.buffer, y * SIZE * 4, SIZE * 4).copy(raw, y * (SIZE * 4 + 1) + 1);
}
const chunk = (type, data) => {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const typeBuf = Buffer.from(type, "ascii");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])));
  return Buffer.concat([len, typeBuf, data, crcBuf]);
};
// PNG CRC32
const crcTable = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const byte of buf) c = crcTable[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const ihdr = Buffer.alloc(13);
ihdr.writeUInt32BE(SIZE, 0);
ihdr.writeUInt32BE(SIZE, 4);
ihdr[8] = 8; // bit depth
ihdr[9] = 6; // color type RGBA
const png = Buffer.concat([
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  chunk("IHDR", ihdr),
  chunk("IDAT", deflateSync(raw, { level: 9 })),
  chunk("IEND", Buffer.alloc(0)),
]);

const out = join(dirname(fileURLToPath(import.meta.url)), "..", "src-tauri", "icons", "app.png");
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, png);
console.log(`已写出 ${out} (${png.length} bytes)`);
