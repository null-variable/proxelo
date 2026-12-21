// Starts `proxelo control` on a temporary data directory, without a proxy
// binary, and writes its setup token for the tests.
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const LISTEN = "127.0.0.1:19543";
export const TOKEN_FILE = join(tmpdir(), "proxelo-e2e-token");

export default async function globalSetup() {
  const bin = process.env.PROXELO_BIN;
  if (!bin) throw new Error("PROXELO_BIN: the proxelo binary to test");
  const data = mkdtempSync(join(tmpdir(), "proxelo-e2e-"));
  const ctl = spawn(bin, ["control", "-data", data, "-listen", LISTEN, "-socket", join(data, "control.sock"), "-proxy", "/nonexistent"], {
    stdio: ["ignore", "ignore", "pipe"],
  });
  let log = "";
  const token = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`no setup token:\n${log}`)), 20_000);
    ctl.stderr.on("data", (b: Buffer) => {
      log += b.toString();
      const m = /setup token:\s+(\S+)/.exec(log);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]!);
      }
    });
    ctl.on("exit", (code) => reject(new Error(`control exited ${code}:\n${log}`)));
  });
  writeFileSync(TOKEN_FILE, token);
  return async () => {
    ctl.kill("SIGTERM");
    await new Promise((r) => ctl.once("exit", r));
    rmSync(data, { recursive: true, force: true });
    rmSync(TOKEN_FILE, { force: true });
  };
}
