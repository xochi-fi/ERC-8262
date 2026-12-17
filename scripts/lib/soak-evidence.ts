import { randomUUID } from "node:crypto";
import fs from "node:fs";
import { dirname, join } from "node:path";
import type { Hex } from "viem";

export interface Publication {
  providerId: bigint;
  root: Hex;
  tx: Hex;
  blockNumber: bigint;
  blockHash: Hex;
  logIndex: number;
}

/** O13b is an exclusive log boundary. O17's pre-start head is inclusive. */
export async function outagePublications(
  control: Publication,
  end: bigint,
  scan: (from: bigint, to: bigint) => Promise<Publication[]>,
): Promise<Publication[]> {
  if (control.providerId !== 1n || end < control.blockNumber)
    throw new Error("O18: invalid provider 1 control or stale pre-restart head");
  const logs = await scan(control.blockNumber, end);
  if (
    !logs.some(
      (p) =>
        p.blockNumber === control.blockNumber &&
        p.blockHash === control.blockHash &&
        p.logIndex === control.logIndex &&
        p.tx === control.tx &&
        p.root === control.root &&
        p.providerId === 1n,
    )
  )
    throw new Error("O18: O13b control missing from the measured chain");
  return logs.filter(
    (p) =>
      p.providerId === 1n &&
      p.blockNumber <= end &&
      (p.blockNumber > control.blockNumber ||
        (p.blockNumber === control.blockNumber && p.logIndex > control.logIndex)),
  );
}

/** Publish a complete checkpoint in one rename, then persist the directory entry. */
export function writeCheckpoint(path: string, value: object): void {
  const json = JSON.stringify(value, null, 2) + "\n";
  const dir = dirname(path);
  const temp = join(dir, `.soak-${randomUUID()}.tmp`);
  const fd = fs.openSync(temp, "wx", 0o600);
  try {
    try {
      fs.writeFileSync(fd, json);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(temp, path);
  } catch (error) {
    fs.rmSync(temp, { force: true });
    throw error;
  }
  const directory = fs.openSync(dir, "r");
  try {
    fs.fsyncSync(directory);
  } finally {
    fs.closeSync(directory);
  }
}
