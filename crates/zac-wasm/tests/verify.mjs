// Usage: node verify.mjs <wasm-bindgen nodejs output dir> <dir of .zac/.zacproof pairs>
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { crc32 } from "node:zlib";

/** A `.zac` whose META section is one zstd frame of `size` zero bytes. */
function bomb(size) {
    const blocks = [];
    for (let left = size; left > 0; ) {
        const n = Math.min(left, 128 << 10);
        left -= n;
        // RLE block header: last | type 1 << 1 | size << 3, then the byte.
        const h = (left === 0 ? 1 : 0) | (1 << 1) | (n << 3);
        blocks.push(h & 255, (h >> 8) & 255, (h >> 16) & 255, 0);
    }
    // Magic, then a frame header with an 8 MB window and no content size.
    const meta = Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x68, ...blocks]);
    const iface = Buffer.from("{}");
    const start = 9 + 2 * 12;
    const entry = (type, offset, length, flags) => {
        const e = Buffer.alloc(12);
        e[0] = type;
        e.writeUInt32LE(offset, 1);
        e.writeUInt32LE(length, 5);
        e[9] = flags;
        return e;
    };
    const body = Buffer.concat([
        Buffer.from("ZAC!"),
        Buffer.from([0, 1, 0, 0, 2]), // v1.0, no flags, two sections
        entry(1, start, meta.length, 1),
        entry(2, start + meta.length, iface.length, 0),
        meta,
        iface,
    ]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32LE(crc32(body));
    return Buffer.concat([body, crc]);
}

const [pkg, files] = process.argv.slice(2).map((p) => resolve(p));
const { verify } = createRequire(import.meta.url)(join(pkg, "zac_wasm.js"));

const names = readdirSync(files)
    .filter((f) => f.endsWith(".zacproof"))
    .map((f) => f.replace(/\.zacproof$/, ""));
assert.ok(names.length > 0, "no test files");

// A few KB that would decompress to 300 MB must hit the 256 MB section cap.
assert.throws(() => verify(bomb(300 << 20), new Uint8Array()), /more than 268435456 bytes/);
console.log("ok decompression bomb is rejected");

let previous;
for (const name of names) {
    const zac = readFileSync(join(files, `${name}.zac`));
    const proof = readFileSync(join(files, `${name}.zacproof`));

    const result = verify(zac, proof);
    assert.deepEqual(result.publicSignals, ["12", "147"], name);
    assert.match(result.zacHash, /^0x[0-9a-f]{64}$/);

    const corrupt = Uint8Array.from(proof);
    corrupt[60] ^= 1;
    assert.throws(() => verify(zac, corrupt), /checksum/i, name);
    if (previous) assert.throws(() => verify(previous, proof), /hash mismatch/i, name);
    previous = zac;
    console.log(`ok ${name}: ${result.protocol} / ${result.curve}`);
}
