"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  KINDS,
  classifyVolume,
  formatSerial,
  parseVolumeJson,
  listVolumes,
  invalidateVolumeCache,
  splitDrivePath,
  describeSource,
  POWERSHELL_SCRIPT,
} = require("../electron/utils/volume-info");

test("a VHD attached by Windows is virtual, a SATA or NVMe disk is fixed", () => {
  assert.equal(classifyVolume({ driveType: 3, busType: "File Backed Virtual", model: "Msft Virtual Disk" }), KINDS.VIRTUAL);
  assert.equal(classifyVolume({ driveType: 3, busType: "SATA", model: "Samsung SSD 870" }), KINDS.FIXED);
  assert.equal(classifyVolume({ driveType: 3, busType: "NVMe", model: "WD Black" }), KINDS.FIXED);
});

test("a raw evidence drive behind a USB write blocker is external, not virtual", () => {
  assert.equal(classifyVolume({ driveType: 3, busType: "USB", model: "Tableau T8u" }), KINDS.EXTERNAL);
  assert.equal(classifyVolume({ driveType: 2, busType: "", model: "" }), KINDS.EXTERNAL);
});

test("third-party image mounters are recognised by model", () => {
  assert.equal(classifyVolume({ driveType: 3, busType: "SCSI", model: "Arsenal Virtual SCSI Disk" }), KINDS.VIRTUAL);
  assert.equal(classifyVolume({ driveType: 3, busType: "SAS", model: "OSFMount Virtual Disk" }), KINDS.VIRTUAL);
});

test("Storage Spaces disks are not mistaken for mounted images", () => {
  // Microsoft's own Storage Spaces reports an MSFT model for genuinely fixed storage.
  assert.equal(classifyVolume({ driveType: 3, busType: "Spaces", model: "Msft Storage Space Device" }), KINDS.FIXED);
});

test("network and unidentifiable drives are never treated as fixed", () => {
  assert.equal(classifyVolume({ driveType: 4 }), KINDS.NETWORK);
  assert.equal(classifyVolume({ driveType: 3, busType: "", model: "" }), KINDS.UNKNOWN);
});

test("volume serials are the unsigned eight-digit hex Windows displays", () => {
  assert.equal(formatSerial(0x1a2b3c4d), "1A2B3C4D");
  assert.equal(formatSerial(-1), "FFFFFFFF", "Win32_Volume reports the serial as a signed 32-bit integer");
  assert.equal(formatSerial(255), "000000FF");
  assert.equal(formatSerial(null), null);
  assert.equal(formatSerial(""), null);
});

test("PowerShell output is parsed whether it holds one volume or several", () => {
  const one = parseVolumeJson(JSON.stringify({ letter: "e", serial: 4660, label: "CASE-042", fileSystem: "NTFS", sizeBytes: 1000, driveType: 3, busType: "File Backed Virtual", model: "Msft Virtual Disk" }));
  assert.equal(one.length, 1);
  assert.deepEqual([one[0].letter, one[0].serial, one[0].kind], ["E", "00001234", KINDS.VIRTUAL]);

  const many = parseVolumeJson(JSON.stringify([
    { letter: "F", serial: 2, driveType: 3, busType: "USB" },
    { letter: "C", serial: 1, driveType: 3, busType: "NVMe" },
    { letter: "?", serial: 3 },
  ]));
  assert.deepEqual(many.map((v) => v.letter), ["C", "F"], "sorted by letter, malformed entries dropped");
  assert.deepEqual(parseVolumeJson(""), []);
});

test("the PowerShell script is constant and takes no input", () => {
  assert.equal(typeof POWERSHELL_SCRIPT, "string");
  assert.doesNotMatch(POWERSHELL_SCRIPT, /\$\{|\$args|\$input|Read-Host/);
});

test("splitDrivePath separates the drive from the path on it", () => {
  assert.deepEqual(splitDrivePath("E:\\Case 42\\x.xlsx"), { drive: "E", relPath: "Case 42\\x.xlsx" });
  assert.deepEqual(splitDrivePath("e:/Case/x.db"), { drive: "E", relPath: "Case\\x.db" });
  assert.equal(splitDrivePath("\\\\server\\share\\x.csv"), null);
  assert.equal(splitDrivePath("/home/user/x.csv"), null);
  assert.equal(splitDrivePath("(merged)"), null);
});

test("listVolumes returns nothing off Windows and never throws when the query fails", async () => {
  invalidateVolumeCache();
  assert.deepEqual(await listVolumes({ platform: "linux", runner: () => { throw new Error("must not run"); } }), []);

  invalidateVolumeCache();
  const failed = await listVolumes({ platform: "win32", runner: async () => { throw new Error("powershell blocked"); } });
  assert.deepEqual(failed, []);
});

test("listVolumes caches within the TTL and refreshes on request", async () => {
  invalidateVolumeCache();
  let runs = 0;
  let clock = 1000;
  const runner = async () => { runs++; return JSON.stringify({ letter: "E", serial: runs, driveType: 3, busType: "USB" }); };
  const opts = { platform: "win32", runner, now: () => clock };

  const first = await listVolumes(opts);
  const second = await listVolumes(opts);
  assert.equal(runs, 1);
  assert.equal(second, first);

  clock += 60_000;
  await listVolumes(opts);
  assert.equal(runs, 2, "an expired cache is re-queried");

  await listVolumes({ ...opts, refresh: true });
  assert.equal(runs, 3, "refresh bypasses the cache");
  invalidateVolumeCache();
});

test("describeSource records the volume identity and the file's size and time", async () => {
  const volumes = [
    { letter: "E", serial: "A1B2C3D4", label: "CASE-042", fileSystem: "NTFS", sizeBytes: 5, kind: KINDS.VIRTUAL, busType: "File Backed Virtual", model: "Msft Virtual Disk" },
    { letter: "D", serial: "11112222", label: "RAW", fileSystem: "NTFS", sizeBytes: 9, kind: KINDS.EXTERNAL, busType: "USB", model: "Tableau" },
  ];
  const source = await describeSource("E:\\Evidence\\Security.evtx", {
    volumesProvider: async () => volumes,
    statSync: () => ({ size: 1234, mtimeMs: 1_700_000_000_123.6 }),
  });

  assert.equal(source.drive, "E");
  assert.equal(source.relPath, "Evidence\\Security.evtx");
  assert.equal(source.volume.serial, "A1B2C3D4");
  assert.equal(source.volume.kind, KINDS.VIRTUAL);
  assert.equal(source.sourceSize, 1234);
  assert.equal(source.sourceMtimeMs, 1_700_000_000_124);
});

test("describeSource still describes the file when the volume cannot be identified", async () => {
  const source = await describeSource("Z:\\x.csv", {
    volumesProvider: async () => { throw new Error("no volumes"); },
    statSync: () => ({ size: 10, mtimeMs: 5 }),
  });
  assert.equal(source.volume, null);
  assert.equal(source.sourceSize, 10);

  const missing = await describeSource("Q:\\gone.csv", {
    volumesProvider: async () => [],
    statSync: () => { throw new Error("ENOENT"); },
  });
  assert.equal(missing.sourceSize, null);
});
