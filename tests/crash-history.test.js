"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const {
  classifySqliteError,
  createCrashHistory,
  createRunSentinel,
  countCrashDumps,
  buildPreviousRunNotice,
} = require("../electron/utils/crash-history");

const tmp = (p) => fs.mkdtempSync(path.join(os.tmpdir(), p));

test("SQLite failures are recognised by code, by message, and by error class", () => {
  assert.deepEqual(classifySqliteError(Object.assign(new Error("x"), { code: "SQLITE_CORRUPT" })), { isSqlite: true, code: "SQLITE_CORRUPT" });
  assert.equal(classifySqliteError(new Error("database disk image is malformed")).code, "SQLITE_CORRUPT");
  assert.equal(classifySqliteError(new Error("disk I/O error")).code, "SQLITE_IOERR");
  assert.equal(classifySqliteError(new Error("database or disk is full")).code, "SQLITE_FULL");
  assert.equal(classifySqliteError(new Error("The database connection is not open")).code, "DB_CLOSED");
  assert.equal(classifySqliteError(Object.assign(new Error("boom"), { name: "SqliteError" })).code, "SQLITE_ERROR");
});

test("ordinary errors are not classified as SQLite", () => {
  assert.equal(classifySqliteError(new Error("Cannot read properties of undefined")).isSqlite, false);
  assert.equal(classifySqliteError(Object.assign(new Error("nope"), { code: "ENOENT" })).isSqlite, false);
  assert.equal(classifySqliteError(null).isSqlite, false);
});

test("an incident is stored with its SQLite code, tab, file and origin", () => {
  const dir = tmp("tle-crash-");
  const history = createCrashHistory({ userDataPath: dir, version: "1.0.14", now: () => 1_000 });

  const entry = history.record({
    origin: "worker:import",
    error: Object.assign(new Error("database disk image is malformed"), { code: "SQLITE_CORRUPT" }),
    tabId: "tab_3",
    filePath: "E:\\Case\\evidence.db",
    jobType: "import",
  });

  assert.equal(entry.sqliteCode, "SQLITE_CORRUPT");
  assert.equal(entry.tabId, "tab_3");
  assert.equal(entry.filePath, "E:\\Case\\evidence.db");
  assert.equal(entry.version, "1.0.14");
  const [stored] = history.readRecent();
  assert.equal(stored.origin, "worker:import");
  assert.equal(stored.jobType, "import");
});

test("history survives a restart and is returned newest first", () => {
  const dir = tmp("tle-crash-restart-");
  let clock = 1;
  const first = createCrashHistory({ userDataPath: dir, now: () => clock++ * 100_000 });
  first.record({ origin: "a", message: "first" });
  first.record({ origin: "b", message: "second" });

  const afterRestart = createCrashHistory({ userDataPath: dir });
  assert.deepEqual(afterRestart.readRecent().map((e) => e.message), ["second", "first"]);
});

test("a repeating failure is recorded once per window, but a fatal one never is dropped", () => {
  const dir = tmp("tle-crash-dedupe-");
  let clock = 0;
  const history = createCrashHistory({ userDataPath: dir, now: () => clock, dedupeWindowMs: 60_000 });
  const err = Object.assign(new Error("disk I/O error"), { code: "SQLITE_IOERR" });

  assert.ok(history.record({ origin: "ipc:query", error: err, tabId: "t1" }));
  clock = 5_000;
  assert.equal(history.record({ origin: "ipc:query", error: err, tabId: "t1" }), null, "same failure inside the window");
  assert.ok(history.record({ origin: "ipc:query", error: err, tabId: "t2" }), "a different tab is a different incident");
  assert.ok(history.record({ origin: "ipc:query", error: err, tabId: "t1", fatal: true }), "a fatal incident is always kept");
  clock = 120_000;
  assert.ok(history.record({ origin: "ipc:query", error: err, tabId: "t1" }), "recorded again once the window has passed");
});

test("history is capped so it cannot grow without bound", () => {
  const dir = tmp("tle-crash-rotate-");
  let clock = 0;
  const history = createCrashHistory({ userDataPath: dir, now: () => (clock += 100_000), maxEntries: 10 });
  for (let i = 0; i < 25; i++) history.record({ origin: "o", message: `m${i}` });

  const entries = history.readRecent(100);
  assert.ok(entries.length <= 10, `kept ${entries.length}`);
  assert.equal(entries[0].message, "m24", "the newest entry is retained");
});

test("a torn or corrupt line does not hide the rest of the history", () => {
  const dir = tmp("tle-crash-torn-");
  const history = createCrashHistory({ userDataPath: dir, now: () => 1 });
  history.record({ origin: "ok", message: "good" });
  fs.appendFileSync(history.historyPath, "{not json\n");
  assert.deepEqual(history.readRecent().map((e) => e.message), ["good"]);
});

test("recording never throws, even when the folder is unwritable", () => {
  const history = createCrashHistory({
    userDataPath: "/definitely/not/writable/here",
    fsImpl: { ...fs, mkdirSync() { throw new Error("EACCES"); }, appendFileSync() { throw new Error("EACCES"); } },
  });
  assert.equal(history.record({ origin: "x", message: "y" }), null);
});

test("a run that never reached a clean quit is reported at the next launch", () => {
  const dir = tmp("tle-sentinel-");
  const first = createRunSentinel({ userDataPath: dir, version: "1.0.13", pid: 100, now: () => 5_000 });
  assert.equal(first.begin(), null, "nothing precedes the very first run");

  // The process dies (native crash, killed): end() is never called.
  const second = createRunSentinel({ userDataPath: dir, version: "1.0.14", pid: 200, now: () => 9_000 });
  const previous = second.begin();
  assert.equal(previous.pid, 100);
  assert.equal(previous.startedAt, 5_000);
  assert.equal(previous.version, "1.0.13");
});

test("a clean quit leaves nothing for the next launch to report", () => {
  const dir = tmp("tle-sentinel-clean-");
  const run = createRunSentinel({ userDataPath: dir, pid: 1, now: () => 1 });
  run.begin();
  run.end();
  assert.equal(createRunSentinel({ userDataPath: dir, pid: 2 }).begin(), null);
});

test("a corrupt sentinel file does not block startup", () => {
  const dir = tmp("tle-sentinel-bad-");
  fs.writeFileSync(path.join(dir, "run-state.json"), "{{{", "utf8");
  assert.equal(createRunSentinel({ userDataPath: dir, pid: 3, now: () => 1 }).begin(), null);
});

test("crash dumps are counted only when written since the previous run started", () => {
  const dir = tmp("tle-dumps-");
  fs.mkdirSync(path.join(dir, "reports"), { recursive: true });
  const old = path.join(dir, "reports", "old.dmp");
  const fresh = path.join(dir, "reports", "fresh.dmp");
  fs.writeFileSync(old, "x");
  fs.writeFileSync(fresh, "x");
  fs.writeFileSync(path.join(dir, "reports", "note.txt"), "x");
  fs.utimesSync(old, new Date(1_000), new Date(1_000));

  assert.equal(countCrashDumps(dir, 60_000), 1);
  assert.equal(countCrashDumps(path.join(dir, "missing"), 0), 0);
  assert.equal(countCrashDumps("", 0), 0);
});

test("the launch notice distinguishes a recorded failure from an unrecorded one", () => {
  const previous = { startedAt: 1_000, version: "1.0.13" };
  const incidents = [
    { time: 500, origin: "older run", message: "belongs to an earlier run" },
    { time: 2_000, origin: "worker:import", message: "disk I/O error", sqliteCode: "SQLITE_IOERR" },
  ];

  const recorded = buildPreviousRunNotice({ previous, incidents, dumpCount: 0, historyPath: "h" });
  assert.equal(recorded.recorded, true);
  assert.equal(recorded.sqlite, true);
  assert.deepEqual(recorded.incidents.map((e) => e.origin), ["worker:import"], "earlier runs are excluded");

  const unrecorded = buildPreviousRunNotice({ previous, incidents: [incidents[0]], dumpCount: 2, historyPath: "h" });
  assert.equal(unrecorded.recorded, false);
  assert.equal(unrecorded.dumpCount, 2);

  assert.equal(buildPreviousRunNotice({ previous: null, incidents }), null);
});
