// Locating a session's source files after drives moved: the IPC the Locate files dialog
// and session restore sit on. The resolution rules themselves are in
// session-path-resolver.test.js; these check the handlers feed them correctly and cope
// with whatever the renderer sends.

"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const Module = require("node:module");

const HANDLERS_PATH = require.resolve("../electron/ipc/session-handlers");

function loadHandlers({ openResult, volumes = [], files = {}, onList } = {}) {
  const origLoad = Module._load;
  Module._load = function (request) {
    if (request === "electron") {
      return {
        app: { getPath: () => os.tmpdir() },
        shell: { openPath: async () => "" },
        dialog: { showOpenDialog: async () => openResult || { canceled: true, filePaths: [] } },
      };
    }
    return origLoad.apply(this, arguments);
  };
  delete require.cache[HANDLERS_PATH];
  let register;
  try { register = require(HANDLERS_PATH); } finally { Module._load = origLoad; }

  const table = new Map(Object.entries(files).map(([p, st]) => [p.toLowerCase(), st === true ? { size: 1, mtimeMs: 1 } : st]));
  const channels = {};
  register((ch, fn) => { channels[ch] = fn; }, () => {}, {
    db: {},
    _activeWindow: () => null,
    enqueueImport: () => {},
    _loadRecentFiles: () => [],
    _saveRecentFiles: () => {},
    _rebuildMenu: () => {},
    _tabMeta: new Map(),
    _pendingIndexTabs: [],
    nextTabId: () => "tab_1",
    updateController: {},
    jobManager: {},
    scheduleIndexBuild: () => {},
    listVolumes: async (opts) => { onList?.(opts); return volumes; },
    pathProbe: {
      exists: (p) => table.has(String(p).toLowerCase()),
      stat: (p) => table.get(String(p).toLowerCase()) || null,
    },
  });
  return channels;
}

const vol = (letter, serial, label, kind = "virtual") => ({ letter, serial, label, kind, fileSystem: "NTFS", busType: "", model: "", sizeBytes: 0 });
const source = (drive, serial, label) => ({ version: 1, drive, relPath: null, volume: { serial, label, kind: "virtual", fileSystem: "NTFS" }, sourceSize: null, sourceMtimeMs: null });

test("resolve-session-paths follows a mounted image to its new drive letter", async () => {
  const h = loadHandlers({
    volumes: [vol("C", "C0C0C0C0", "", "fixed"), vol("F", "AAAA0001", "CASE-1")],
    files: { "F:\\Case\\a.xlsx": true },
  });

  const r = await h["resolve-session-paths"](null, {
    tabs: [{ filePath: "E:\\Case\\a.xlsx", source: source("E", "AAAA0001", "CASE-1") }],
  });

  assert.equal(r.results[0].path, "F:\\Case\\a.xlsx");
  assert.equal(r.results[0].status, "relocated");
  assert.deepEqual(r.groups, []);
  assert.deepEqual(r.relocated.map((m) => [m.from, m.to, m.count]), [["E", "F", 1]]);
});

test("resolve-session-paths reports an unmounted volume once, with its identity", async () => {
  const h = loadHandlers({ volumes: [vol("C", "C0C0C0C0", "", "fixed")] });

  const r = await h["resolve-session-paths"](null, {
    tabs: [
      { filePath: "E:\\Case\\a.xlsx", source: source("E", "AAAA0001", "CASE-1") },
      { filePath: "E:\\Case\\b.db", source: source("E", "AAAA0001", "CASE-1") },
    ],
  });

  assert.equal(r.groups.length, 1);
  assert.equal(r.groups[0].serial, "AAAA0001");
  assert.equal(r.groups[0].label, "CASE-1");
  assert.deepEqual(r.groups[0].items, [0, 1]);
});

test("resolve-session-paths re-reads the mounted volumes when asked to retry", async () => {
  const calls = [];
  const h = loadHandlers({ volumes: [], onList: (opts) => calls.push(opts) });

  await h["resolve-session-paths"](null, { tabs: [] });
  await h["resolve-session-paths"](null, { tabs: [], refresh: true });

  assert.equal(calls[0].refresh, false);
  assert.equal(calls[1].refresh, true, "Retry must bypass the cached volume list");
});

test("resolve-session-paths survives malformed input from the renderer", async () => {
  const h = loadHandlers();
  assert.deepEqual((await h["resolve-session-paths"](null, {})).results, []);
  assert.deepEqual((await h["resolve-session-paths"](null, { tabs: "nope" })).results, []);

  const r = await h["resolve-session-paths"](null, { tabs: [null, { filePath: 42 }, { filePath: "E:\\x.csv", source: "bad" }] });
  assert.equal(r.results.length, 3);
});

test("pick-relocation-root returns the chosen folder, and cancellation is not an error", async () => {
  const picked = loadHandlers({ openResult: { canceled: false, filePaths: ["H:\\Mounted"] } });
  assert.deepEqual(await picked["pick-relocation-root"](null, {}), { path: "H:\\Mounted" });

  const cancelled = loadHandlers({ openResult: { canceled: true, filePaths: [] } });
  assert.deepEqual(await cancelled["pick-relocation-root"](null, {}), { canceled: true });
});

test("remap-session-paths finds each file under the folder picked for its volume", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tle-remap-"));
  fs.mkdirSync(path.join(root, "Triage"), { recursive: true });
  fs.writeFileSync(path.join(root, "Triage", "mft.csv"), "x");
  const h = loadHandlers({ files: { [path.join(root, "Triage", "mft.csv")]: true } });

  const r = await h["remap-session-paths"](null, {
    root,
    items: [
      { index: 0, relPath: "Case\\Triage\\mft.csv" },
      { index: 1, relPath: "Case\\Triage\\missing.csv" },
    ],
  });

  assert.equal(r.items[0].path, path.join(root, "Triage", "mft.csv"));
  assert.equal(r.items[1].path, null);
  fs.rmSync(root, { recursive: true, force: true });
});

test("remap-session-paths refuses a missing folder and bad items", async () => {
  const h = loadHandlers();
  assert.ok((await h["remap-session-paths"](null, { items: [] })).error);
  assert.deepEqual((await h["remap-session-paths"](null, { root: "H:\\x", items: [{ index: 0 }, null] })).items.map((i) => i.path), [null, null]);
});
