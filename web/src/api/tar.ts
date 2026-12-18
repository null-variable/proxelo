// tar builds an uncompressed ustar archive of files, by path. Paths over
// the ustar limits (100 bytes of name, 155 of prefix) are refused.
export async function tar(files: { path: string; data: Blob }[]): Promise<Blob> {
  const enc = new TextEncoder();
  const parts: BlobPart[] = [];
  for (const f of files) {
    const p = enc.encode(f.path);
    let name = p, prefix = new Uint8Array(0);
    if (p.length > 100) {
      // Split at a "/" so the name fits in 100 bytes and the rest in 155.
      let cut = -1;
      for (let i = p.length - 101; i < p.length && i <= 155; i++) if (i >= 0 && p[i] === 0x2f) { cut = i; break; }
      if (cut < 0) throw new Error(`path too long for an archive: ${f.path}`);
      prefix = p.subarray(0, cut);
      name = p.subarray(cut + 1);
    }
    const h = new Uint8Array(512);
    const put = (off: number, s: Uint8Array | string) => h.set(typeof s === "string" ? enc.encode(s) : s, off);
    const octal = (off: number, len: number, n: number) => put(off, n.toString(8).padStart(len - 1, "0") + "\0");
    put(0, name);
    octal(100, 8, 0o644);
    octal(108, 8, 0);
    octal(116, 8, 0);
    octal(124, 12, f.data.size);
    octal(136, 12, Math.floor(Date.now() / 1000));
    put(148, "        ");
    put(156, "0");
    put(257, "ustar\0");
    put(263, "00");
    put(345, prefix);
    let sum = 0;
    for (const b of h) sum += b;
    put(148, sum.toString(8).padStart(6, "0") + "\0 ");
    parts.push(h, f.data);
    const pad = (512 - (f.data.size % 512)) % 512;
    if (pad) parts.push(new Uint8Array(pad));
  }
  parts.push(new Uint8Array(1024));
  return new Blob(parts, { type: "application/x-tar" });
}
