import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  outagePublications,
  writeCheckpoint,
  type Publication,
} from "../../scripts/lib/soak-evidence.ts";

describe("O18 publication window", () => {
  const control: Publication = {
    blockNumber: 40n,
    blockHash: "0x40",
    logIndex: 3,
    tx: "0x01",
    root: "0x10",
    providerId: 1n,
  };

  it("excludes O13b and earlier logs but retains a later provider 1 log in the same block", async () => {
    const later = { ...control, logIndex: 4, root: "0x11" } as const;
    const scan = vi.fn(async () => [
      { ...control, logIndex: 2 },
      control,
      later,
      { ...control, logIndex: 5, providerId: 2n },
    ]);
    await expect(outagePublications(control, 40n, scan)).resolves.toEqual([later]);
    expect(scan).toHaveBeenCalledWith(40n, 40n);
  });

  it("includes the pre-restart head and never counts a later block, even with an overbroad RPC result", async () => {
    const last = {
      ...control,
      blockNumber: 42n,
      blockHash: "0x42",
      logIndex: 0,
      root: "0x12",
    } as const;
    const after = { ...last, blockNumber: 43n, blockHash: "0x43" } as const;
    const scan = vi.fn(async () => [control, last, after]);
    await expect(outagePublications(control, 42n, scan)).resolves.toEqual([last]);
    expect(scan).toHaveBeenCalledWith(40n, 42n);
    await expect(outagePublications(control, 42n, async () => [control, after])).resolves.toEqual(
      [],
    );
  });

  it("rejects a stale head or a missing or replaced control instead of reporting a clean window", async () => {
    await expect(outagePublications(control, 39n, async () => [])).rejects.toThrow("stale");
    await expect(outagePublications(control, 42n, async () => [])).rejects.toThrow("missing");
    await expect(
      outagePublications(control, 42n, async () => [{ ...control, blockHash: "0x99" }]),
    ).rejects.toThrow("missing");
  });
});

describe("atomic soak checkpoints", () => {
  let dir: string;
  const previous = { aborted: true, drillKeys: ["key"], drillAttestations: ["hash"] };
  function setup() {
    dir = fs.mkdtempSync(join(tmpdir(), "soak-checkpoint-"));
    const path = join(dir, "results.json");
    writeCheckpoint(path, previous);
    return path;
  }
  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("publishes the new complete file while a reader of the previous inode retains its checkpoint", () => {
    const path = setup();
    const old = fs.openSync(path, "r");
    try {
      const next = { ...previous, aborted: false };
      writeCheckpoint(path, next);
      expect(JSON.parse(fs.readFileSync(old, "utf8"))).toEqual(previous);
      expect(JSON.parse(fs.readFileSync(path, "utf8"))).toEqual(next);
      expect(fs.readdirSync(dir)).toEqual(["results.json"]);
    } finally {
      fs.closeSync(old);
    }
  });

  it("keeps the previous complete file after a partial write", () => {
    const path = setup();
    vi.spyOn(fs, "writeFileSync").mockImplementationOnce((fd) => {
      fs.writeSync(fd as number, '{"aborted":');
      throw new Error("interrupted write");
    });
    expect(() => writeCheckpoint(path, { aborted: false })).toThrow("interrupted write");
    expect(JSON.parse(fs.readFileSync(path, "utf8"))).toEqual(previous);
    expect(fs.readdirSync(dir)).toEqual(["results.json"]);
  });

  it("leaves the previous file intact when the rename fails", () => {
    const path = setup();
    vi.spyOn(fs, "renameSync").mockImplementationOnce(() => {
      throw new Error("rename failed");
    });
    expect(() => writeCheckpoint(path, { aborted: false })).toThrow("rename failed");
    expect(JSON.parse(fs.readFileSync(path, "utf8"))).toEqual(previous);
    expect(fs.readdirSync(dir)).toEqual(["results.json"]);
  });
});
