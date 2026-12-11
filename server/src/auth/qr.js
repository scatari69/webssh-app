'use strict';

/**
 * Минимальный генератор QR-кодов (ISO/IEC 18004, байтовый режим, коррекция M)
 * в SVG для ссылок `otpauth://`. Без внешних зависимостей.
 */

// shortcut: versions 1..10 EC-M (up to 213 UTF-8 bytes), extend table if URIs grow longer
// [totalCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data, alignCenters]
const VERSIONS = [
  null,
  [26, 10, 1, 16, 0, 0, []],
  [44, 16, 1, 28, 0, 0, [6, 18]],
  [70, 26, 1, 44, 0, 0, [6, 22]],
  [100, 18, 2, 32, 0, 0, [6, 26]],
  [134, 24, 2, 43, 0, 0, [6, 30]],
  [172, 16, 4, 27, 0, 0, [6, 34]],
  [196, 18, 4, 31, 0, 0, [6, 22, 38]],
  [242, 22, 2, 38, 2, 39, [6, 24, 42]],
  [292, 22, 3, 36, 2, 37, [6, 26, 46]],
  [346, 26, 4, 43, 1, 44, [6, 28, 50]],
];

const QUIET_ZONE = 4;

function gfMul(a, b) {
  let r = 0;
  for (let i = 0; i < 8; i += 1) {
    if (b & 1) r ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1d;
    b >>= 1;
  }
  return r;
}

function rsGenerator(deg) {
  let poly = [1];
  let e = 1;
  for (let i = 0; i < deg; i += 1) {
    const next = new Array(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], e);
    }
    poly = next;
    e = gfMul(e, 2);
  }
  return poly;
}

function rsRemainder(data, deg) {
  const gen = rsGenerator(deg);
  const rem = new Array(deg).fill(0);
  for (const byte of data) {
    const factor = byte ^ rem.shift();
    rem.push(0);
    for (let i = 0; i < deg; i += 1) {
      rem[i] ^= gfMul(gen[i + 1], factor);
    }
  }
  return rem;
}

function bchFormat(data5) {
  let d = data5 << 10;
  for (let i = 4; i >= 0; i -= 1) {
    if (d & (1 << (i + 10))) d ^= 0x537 << i;
  }
  return ((data5 << 10) | d) ^ 0x5412;
}

function bchVersion(ver) {
  let d = ver << 12;
  for (let i = 5; i >= 0; i -= 1) {
    if (d & (1 << (i + 12))) d ^= 0x1f25 << i;
  }
  return (ver << 12) | d;
}

function maskBit(m, r, c) {
  switch (m) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return ((r >> 1) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function encodeMatrix(text) {
  const raw = Buffer.from(String(text), 'utf8');

  let ver = 0;
  for (let v = 1; v < VERSIONS.length; v += 1) {
    const [, , g1b, g1d, g2b, g2d] = VERSIONS[v];
    const capBits = (g1b * g1d + g2b * g2d) * 8;
    const countBits = v < 10 ? 8 : 16;
    if (4 + countBits + raw.length * 8 <= capBits) {
      ver = v;
      break;
    }
  }
  if (!ver) throw new RangeError(`QR payload too long (${raw.length} bytes)`);

  const [, ecLen, g1b, g1d, g2b, g2d, align] = VERSIONS[ver];
  const cap = g1b * g1d + g2b * g2d;
  const countBits = ver < 10 ? 8 : 16;

  const bits = [];
  const pushBits = (val, n) => {
    for (let i = n - 1; i >= 0; i -= 1) bits.push((val >> i) & 1);
  };

  pushBits(0b0100, 4);
  pushBits(raw.length, countBits);
  for (const b of raw) pushBits(b, 8);
  for (let i = Math.min(4, cap * 8 - bits.length); i > 0; i -= 1) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j += 1) byte = (byte << 1) | bits[i + j];
    data.push(byte);
  }
  for (let pi = 0; data.length < cap; pi += 1) {
    data.push(pi & 1 ? 0x11 : 0xec);
  }

  const blocks = [];
  const ecs = [];
  let off = 0;
  for (const [count, len] of [
    [g1b, g1d],
    [g2b, g2d],
  ]) {
    for (let i = 0; i < count; i += 1) {
      const blk = data.slice(off, off + len);
      off += len;
      blocks.push(blk);
      ecs.push(rsRemainder(blk, ecLen));
    }
  }

  const cw = [];
  const maxData = Math.max(...blocks.map((b) => b.length));
  for (let i = 0; i < maxData; i += 1) {
    for (const blk of blocks) {
      if (i < blk.length) cw.push(blk[i]);
    }
  }
  for (let i = 0; i < ecLen; i += 1) {
    for (const ec of ecs) cw.push(ec[i]);
  }

  const size = ver * 4 + 17;
  const mod = Array.from({ length: size }, () => new Array(size).fill(false));
  const fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const setFn = (r, c, val) => {
    mod[r][c] = Boolean(val);
    fn[r][c] = true;
  };

  const finder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r >= 0 && r < size && c >= 0 && c < size) {
          const d = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
          setFn(r, c, d !== 2 && d !== 4);
        }
      }
    }
  };
  finder(0, 0);
  finder(0, size - 7);
  finder(size - 7, 0);

  for (let i = 8; i < size - 8; i += 1) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }

  for (let i = 0; i < align.length; i += 1) {
    for (let j = 0; j < align.length; j += 1) {
      // Пропускаем только углы с поисковыми узорами, не трогая полосы синхронизации.
      if ((i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0)) {
        continue;
      }
      const r0 = align[i];
      const c0 = align[j];
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          setFn(r0 + dr, c0 + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
        }
      }
    }
  }

  for (let i = 0; i < 9; i += 1) {
    if (i !== 6) {
      setFn(8, i, false);
      setFn(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i += 1) {
    setFn(8, size - 1 - i, false);
    setFn(size - 1 - i, 8, false);
  }
  setFn(size - 8, 8, true);

  if (ver >= 7) {
    const vbits = bchVersion(ver);
    for (let i = 0; i < 18; i += 1) {
      const bit = (vbits >> i) & 1;
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      setFn(r, c, bit);
      setFn(c, r, bit);
    }
  }

  let bi = 0;
  const totalBits = cw.length * 8;
  let up = true;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col -= 1;
    for (let step = 0; step < size; step += 1) {
      const r = up ? size - 1 - step : step;
      for (let dc = 0; dc >= -1; dc -= 1) {
        const c = col + dc;
        if (!fn[r][c]) {
          mod[r][c] = bi < totalBits ? Boolean((cw[bi >> 3] >> (7 - (bi & 7))) & 1) : false;
          bi += 1;
        }
      }
    }
    up = !up;
  }

  let bestGrid = null;
  let bestPenalty = Infinity;

  for (let m = 0; m < 8; m += 1) {
    const g = mod.map((row) => row.slice());
    for (let r = 0; r < size; r += 1) {
      for (let c = 0; c < size; c += 1) {
        if (!fn[r][c] && maskBit(m, r, c)) g[r][c] = !g[r][c];
      }
    }

    // Форматная информация для EC-M (0b00) и маски m.
    const fbits = bchFormat((0b00 << 3) | m);
    for (let i = 0; i < 6; i += 1) g[8][i] = Boolean((fbits >> (14 - i)) & 1);
    g[8][7] = Boolean((fbits >> 8) & 1);
    g[8][8] = Boolean((fbits >> 7) & 1);
    g[7][8] = Boolean((fbits >> 6) & 1);
    for (let i = 0; i < 6; i += 1) g[5 - i][8] = Boolean((fbits >> (5 - i)) & 1);
    for (let i = 0; i < 8; i += 1) g[8][size - 1 - i] = Boolean((fbits >> i) & 1);
    for (let i = 0; i < 7; i += 1) g[size - 1 - i][8] = Boolean((fbits >> (14 - i)) & 1);

    let penalty = 0;
    let dark = 0;
    for (let r = 0; r < size; r += 1) {
      let runR = 1;
      let runC = 1;
      for (let c = 0; c < size; c += 1) {
        if (g[r][c]) dark += 1;
        if (c > 0) {
          if (g[r][c] === g[r][c - 1]) {
            runR += 1;
            if (runR === 5) penalty += 3;
            else if (runR > 5) penalty += 1;
          } else {
            runR = 1;
          }
          if (g[c][r] === g[c - 1][r]) {
            runC += 1;
            if (runC === 5) penalty += 3;
            else if (runC > 5) penalty += 1;
          } else {
            runC = 1;
          }
        }
      }
    }
    for (let r = 0; r < size - 1; r += 1) {
      for (let c = 0; c < size - 1; c += 1) {
        const v = g[r][c];
        if (v === g[r][c + 1] && v === g[r + 1][c] && v === g[r + 1][c + 1]) penalty += 3;
      }
    }
    penalty += Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10;

    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestGrid = g;
    }
  }

  return bestGrid;
}

function toSvg(text) {
  const grid = encodeMatrix(text);
  const dim = grid.length + QUIET_ZONE * 2;
  const parts = [];

  for (let r = 0; r < grid.length; r += 1) {
    let c = 0;
    while (c < grid.length) {
      if (!grid[r][c]) {
        c += 1;
        continue;
      }
      const start = c;
      while (c < grid.length && grid[r][c]) c += 1;
      parts.push(`M${start + QUIET_ZONE},${r + QUIET_ZONE}h${c - start}v1h-${c - start}z`);
    }
  }

  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" shape-rendering="crispEdges">` +
    `<rect width="100%" height="100%" fill="#fff"/>` +
    `<path fill="#000" d="${parts.join('')}"/>` +
    `</svg>`
  );
}

function toDataUri(text) {
  return `data:image/svg+xml;base64,${Buffer.from(toSvg(text), 'utf8').toString('base64')}`;
}

module.exports = { encodeMatrix, toSvg, toDataUri };
