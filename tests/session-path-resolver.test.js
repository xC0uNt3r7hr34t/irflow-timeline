"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const { resolveSessionTabs, remapUnderRoot, STATUS } = require("../electron/utils/session-path-resolver");

function vol(letter, serial, label, kind = "virtual") {
  return { letter, serial, label, kind, fileSystem: "NTFS", busType: "", model: "", sizeBytes: 0 };
}

function savedSource(drive, serial, label, extras = {}) {
  return {
    version: 1,
    drive,
    relPath: null,
    volume: { serial, label, kind: extras.kind || "virtual", fileSystem: "NTFS" },
    sourceSize: extras.size ?? null,
    sourceMtimeMs: extras.mtime ?? null,
  };
}

/** Files present on disk, keyed by full path (case-insensitive, like NTFS). */
function fs(files) {
  const table = new Map(Object.entries(files).map(([p, st]) => [p.toLowerCase(), st === true ? { size: 1, mtimeMs: 1 } : st]));
  return {
    exists: (p) => table.has(String(p).toLowerCase()),
    stat: (p) => table.get(String(p).toLowerCase()) || null,
  };
}

test("an unchanged drive letter resolves silently", () => {
  const io = fs({ "E:\\Case\\a.xlsx": true });
  const { results, groups } = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx", source: savedSource("E", "AAAA0001", "CASE-1") }],
    { volumes: [vol("C", "C0C0C0C0", "", "fixed"), vol("E", "AAAA0001", "CASE-1")], ...io },
  );
  assert.equal(results[0].status, STATUS.OK);
  assert.equal(results[0].path, "E:\\Case\\a.xlsx");
  assert.deepEqual(groups, []);
});

test("a mounted image that comes back under another letter is found by serial", () => {
  const io = fs({ "F:\\Case\\a.xlsx": true, "F:\\Case\\b.db": true });
  const { results, groups, relocated } = resolveSessionTabs(
    [
      { filePath: "E:\\Case\\a.xlsx", source: savedSource("E", "AAAA0001", "CASE-1") },
      { filePath: "E:\\Case\\b.db", source: savedSource("E", "AAAA0001", "CASE-1") },
    ],
    { volumes: [vol("C", "C0C0C0C0", "", "fixed"), vol("F", "AAAA0001", "CASE-1")], ...io },
  );
  assert.deepEqual(results.map((r) => [r.status, r.path]), [
    [STATUS.RELOCATED, "F:\\Case\\a.xlsx"],
    [STATUS.RELOCATED, "F:\\Case\\b.db"],
  ]);
  assert.deepEqual(groups, []);
  assert.deepEqual(relocated, [{ from: "E", to: "F", label: "CASE-1", count: 2 }]);
});

test("files from several volumes in one session each resolve to their own drive", () => {
  const io = fs({
    "G:\\Triage\\mft.csv": true,        // mounted image, moved E -> G
    "D:\\Raw\\Security.evtx": true,     // raw evidence drive, did not move
  });
  const { results, groups } = resolveSessionTabs(
    [
      { filePath: "E:\\Triage\\mft.csv", source: savedSource("E", "AAAA0001", "IMG-1") },
      { filePath: "D:\\Raw\\Security.evtx", source: savedSource("D", "BBBB0002", "RAW-1", { kind: "external" }) },
    ],
    { volumes: [vol("D", "BBBB0002", "RAW-1", "external"), vol("G", "AAAA0001", "IMG-1")], ...io },
  );
  assert.equal(results[0].path, "G:\\Triage\\mft.csv");
  assert.equal(results[0].status, STATUS.RELOCATED);
  assert.equal(results[1].path, "D:\\Raw\\Security.evtx");
  assert.equal(results[1].status, STATUS.OK);
  assert.deepEqual(groups, []);
});

test("a letter that now holds a different volume is not loaded silently", () => {
  // E: used to be CASE-1. It is now a different image with a file at the same path.
  const io = fs({ "E:\\Case\\a.xlsx": true });
  const { results, groups } = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx", source: savedSource("E", "AAAA0001", "CASE-1") }],
    { volumes: [vol("E", "ZZZZ9999", "OTHER-CASE")], ...io },
  );
  assert.equal(results[0].status, STATUS.VOLUME_OFFLINE);
  assert.match(results[0].reason, /now holds a different volume/);
  assert.match(results[0].reason, /OTHER-CASE/);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].serial, "AAAA0001");
});

test("an unmounted volume is reported per volume, not per file", () => {
  const io = fs({});
  const { results, groups } = resolveSessionTabs(
    [
      { filePath: "E:\\Case\\a.xlsx", source: savedSource("E", "AAAA0001", "CASE-1") },
      { filePath: "E:\\Case\\b.xlsx", source: savedSource("E", "AAAA0001", "CASE-1") },
      { filePath: "E:\\Other\\c.db", source: savedSource("E", "AAAA0001", "CASE-1") },
    ],
    { volumes: [vol("C", "C0C0C0C0", "", "fixed")], ...io },
  );
  assert.ok(results.every((r) => r.status === STATUS.VOLUME_OFFLINE));
  assert.equal(groups.length, 1, "one prompt for the volume, however many files were on it");
  assert.deepEqual(groups[0].items, [0, 1, 2]);
  assert.equal(groups[0].label, "CASE-1");
});

test("a fixed disk or evidence drive that is offline is never guessed at by path", () => {
  // The same relative path exists on another drive, but the serial says it is not the same disk.
  const io = fs({ "F:\\Raw\\Security.evtx": true });
  const { results } = resolveSessionTabs(
    [{ filePath: "D:\\Raw\\Security.evtx", source: savedSource("D", "BBBB0002", "RAW-1", { kind: "external" }) }],
    { volumes: [vol("F", "FFFF0006", "SOMETHING-ELSE", "virtual")], ...io },
  );
  assert.equal(results[0].status, STATUS.VOLUME_OFFLINE);
  assert.notEqual(results[0].path, "F:\\Raw\\Security.evtx");
});

test("two mounted copies of one image are ambiguous", () => {
  const io = fs({ "F:\\Case\\a.xlsx": true, "G:\\Case\\a.xlsx": true });
  const { results, groups } = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx", source: savedSource("E", "AAAA0001", "CASE-1") }],
    { volumes: [vol("F", "AAAA0001", "CASE-1"), vol("G", "AAAA0001", "CASE-1")], ...io },
  );
  assert.equal(results[0].status, STATUS.AMBIGUOUS);
  assert.deepEqual(results[0].candidates.map((c) => c.letter), ["F", "G"]);
  assert.equal(groups.length, 1);
});

test("the right volume is mounted but the file is not on it", () => {
  const io = fs({});
  const { results } = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx", source: savedSource("E", "AAAA0001", "CASE-1") }],
    { volumes: [vol("F", "AAAA0001", "CASE-1")], ...io },
  );
  assert.equal(results[0].status, STATUS.MISSING_FILE);
  assert.match(results[0].reason, /F:/);
});

test("a file whose size changed since it was analysed is flagged, not loaded silently", () => {
  const io = fs({ "F:\\Case\\a.xlsx": { size: 999, mtimeMs: 1000 } });
  const { results, groups } = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx", source: savedSource("E", "AAAA0001", "CASE-1", { size: 500, mtime: 1000 }) }],
    { volumes: [vol("F", "AAAA0001", "CASE-1")], ...io },
  );
  assert.equal(results[0].status, STATUS.CHANGED);
  assert.match(results[0].reason, /999/);
  assert.equal(groups.length, 1);
});

test("a modified time within filesystem rounding is not a change", () => {
  const io = fs({ "E:\\Case\\a.xlsx": { size: 500, mtimeMs: 1000 + 1500 } });
  const { results } = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx", source: savedSource("E", "AAAA0001", "CASE-1", { size: 500, mtime: 1000 }) }],
    { volumes: [vol("E", "AAAA0001", "CASE-1")], ...io },
  );
  assert.equal(results[0].status, STATUS.OK);

  const moved = fs({ "E:\\Case\\a.xlsx": { size: 500, mtimeMs: 1000 + 60_000 } });
  const changed = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx", source: savedSource("E", "AAAA0001", "CASE-1", { size: 500, mtime: 1000 }) }],
    { volumes: [vol("E", "AAAA0001", "CASE-1")], ...moved },
  );
  assert.equal(changed.results[0].status, STATUS.CHANGED);
});

test("an older session with no volume identity keeps working when the path still exists", () => {
  const io = fs({ "E:\\Case\\a.xlsx": true });
  const { results } = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx" }],
    { volumes: [vol("E", "AAAA0001", "CASE-1")], ...io },
  );
  assert.equal(results[0].status, STATUS.OK);
});

test("an older session finds a unique match on a mounted image and says it is unverified", () => {
  const io = fs({ "F:\\Case\\a.xlsx": true });
  const { results, relocated } = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx" }],
    { volumes: [vol("C", "C0C0C0C0", "", "fixed"), vol("F", "AAAA0001", "CASE-1", "virtual")], ...io },
  );
  assert.equal(results[0].status, STATUS.RELOCATED_UNVERIFIED);
  assert.equal(results[0].path, "F:\\Case\\a.xlsx");
  assert.equal(relocated[0].unverified, true);
});

test("an older session never guesses onto a fixed disk or network drive", () => {
  const io = fs({ "C:\\Case\\a.xlsx": true, "N:\\Case\\a.xlsx": true });
  const { results } = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx" }],
    { volumes: [vol("C", "C0C0C0C0", "", "fixed"), vol("N", "NNNN0001", "share", "network")], ...io },
  );
  assert.equal(results[0].status, STATUS.VOLUME_OFFLINE);
});

test("an older session with the path on two mounted images is ambiguous", () => {
  const io = fs({ "F:\\Case\\a.xlsx": true, "G:\\Case\\a.xlsx": true });
  const { results } = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx" }],
    { volumes: [vol("F", "1", "A"), vol("G", "2", "B")], ...io },
  );
  assert.equal(results[0].status, STATUS.AMBIGUOUS);
  assert.equal(results[0].candidates.length, 2);
});

test("with no volume list available the exact saved path is all that is checked", () => {
  // Non-Windows, or the volume query failed: identity cannot be verified either way.
  const io = fs({ "E:\\Case\\a.xlsx": true });
  const ok = resolveSessionTabs(
    [{ filePath: "E:\\Case\\a.xlsx", source: savedSource("E", "AAAA0001", "CASE-1") }],
    { volumes: [], ...io },
  );
  assert.equal(ok.results[0].status, STATUS.OK);

  const gone = resolveSessionTabs(
    [{ filePath: "Q:\\x.csv", source: savedSource("Q", "QQQQ0001", "Q") }],
    { volumes: [], ...fs({}) },
  );
  assert.equal(gone.results[0].status, STATUS.VOLUME_OFFLINE);
});

test("paths that are not drive paths pass through untouched", () => {
  const { results, groups } = resolveSessionTabs(
    [{ filePath: "(merged)" }, { filePath: "" }, { filePath: "\\\\srv\\share\\x.csv" }, { filePath: "/mnt/evidence/x.csv" }],
    { volumes: [], ...fs({}) },
  );
  assert.ok(results.every((r) => r.status === STATUS.OK));
  assert.deepEqual(results.map((r) => r.path), ["(merged)", "", "\\\\srv\\share\\x.csv", "/mnt/evidence/x.csv"]);
  assert.deepEqual(groups, []);
});

test("remapUnderRoot finds the saved path under a folder the examiner picked", () => {
  const io = fs({ "H:\\Mounted\\Case\\Triage\\mft.csv": true });
  assert.equal(remapUnderRoot("Case\\Triage\\mft.csv", "H:\\Mounted", io.exists), "H:\\Mounted\\Case\\Triage\\mft.csv");
});

test("remapUnderRoot tolerates the picked folder being deeper than the saved root", () => {
  // Saved as E:\Case\Triage\mft.csv; the examiner picked the Triage folder itself.
  const io = fs({ "H:\\Mounted\\Triage\\mft.csv": true });
  assert.equal(remapUnderRoot("Case\\Triage\\mft.csv", "H:\\Mounted\\Triage", io.exists), "H:\\Mounted\\Triage\\mft.csv");
  assert.equal(remapUnderRoot("Case\\Triage\\mft.csv", "H:\\Mounted\\Nothing", io.exists), null);
});
