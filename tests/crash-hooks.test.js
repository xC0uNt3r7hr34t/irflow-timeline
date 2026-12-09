"use strict";

// The places failures are observed — fatal recovery and worker threads — hand them to the
// crash history, so a SQLite failure leaves something behind after a restart.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { JobManager } = require("../electron/jobs/job-manager");
const { createFatalRecovery } = require("../electron/utils/fatal-recovery");
const { createCrashHistory } = require("../electron/utils/crash-history");

const tmp = (prefix) => fs.mkdtempSync(path.join(os.tmpdir(), prefix));

function workerFile(dir, name, body) {
  const file = path.join(dir, name);
  fs.writeFileSync(file, `"use strict";\n${body}\n`);
  return file;
}

function managerWithReports() {
  const reports = [];
  const manager = new JobManager({
    safeSend: () => {},
    dbg: () => {},
    onWorkerFailure: (info) => reports.push(info),
  });
  return { manager, reports };
}

test("a fatal error is written to the crash history, not only the short-lived marker", () => {
  const userDataPath = tmp("tle-fatal-history-");
  const history = createCrashHistory({ userDataPath, version: "1.0.14" });
  const recovery = createFatalRecovery({
    app: { getPath: () => userDataPath, getVersion: () => "1.0.14", relaunch() {}, exit() {} },
    dialog: { showErrorBox() {} },
    userDataPath,
    crashHistory: history,
    now: () => 1_000_000,
  });

  const err = Object.assign(new Error("database disk image is malformed"), { code: "SQLITE_CORRUPT" });
  recovery.handleFatal(err, "uncaughtException");

  const [entry] = history.readRecent();
  assert.equal(entry.origin, "uncaughtException");
  assert.equal(entry.fatal, true);
  assert.equal(entry.sqliteCode, "SQLITE_CORRUPT");
  assert.equal(entry.relaunching, true);
});

test("a history that cannot be written does not stop fatal recovery", () => {
  const userDataPath = tmp("tle-fatal-history-broken-");
  const calls = [];
  const recovery = createFatalRecovery({
    app: { getPath: () => userDataPath, relaunch: () => calls.push("relaunch"), exit: () => calls.push("exit") },
    dialog: { showErrorBox() {} },
    userDataPath,
    crashHistory: { record() { throw new Error("disk full"); } },
  });

  recovery.handleFatal(new Error("boom"), "test");
  assert.deepEqual(calls, ["relaunch", "exit"]);
});

test("a worker that throws a SQLite error is reported with its tab, file and job", async (t) => {
  const dir = tmp("tle-worker-sqlite-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = workerFile(dir, "sqlite-throw.js", [
    'const err = new Error("disk I/O error");',
    'err.code = "SQLITE_IOERR";',
    "throw err;",
  ].join("\n"));

  const { manager, reports } = managerWithReports();
  const { promise } = manager.startWorkerJob({
    type: "import",
    worker: file,
    metadata: { tabId: "tab_7", filePath: "E:\\Case\\evidence.db" },
  });
  await assert.rejects(promise, /disk I\/O error/);

  assert.equal(reports.length, 1);
  assert.equal(reports[0].tabId, "tab_7");
  assert.equal(reports[0].filePath, "E:\\Case\\evidence.db");
  assert.equal(reports[0].jobType, "import");
  assert.equal(reports[0].how, "error");
  assert.equal(reports[0].error.code, "SQLITE_IOERR");
});

test("a worker that dies without a result is reported", async (t) => {
  const dir = tmp("tle-worker-died-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = workerFile(dir, "dies.js", "process.exit(9);");

  const { manager, reports } = managerWithReports();
  const { promise } = manager.startWorkerJob({ type: "index", worker: file, metadata: { tabId: "tab_2" } });
  await assert.rejects(promise, /code 9/);

  assert.equal(reports.length, 1);
  assert.equal(reports[0].how, "exit");
  assert.equal(reports[0].tabId, "tab_2");
});

test("a job that succeeds is not reported", async (t) => {
  const dir = tmp("tle-worker-ok-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = workerFile(dir, "ok.js", 'require("worker_threads").parentPort.postMessage({ type: "result", result: { ok: true } });');

  const { manager, reports } = managerWithReports();
  await manager.startWorkerJob({ type: "import", worker: file }).promise;
  assert.deepEqual(reports, []);
});

test("a job the examiner cancelled is not reported as a failure", async (t) => {
  const dir = tmp("tle-worker-cancel-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = workerFile(dir, "hang.js", "setInterval(() => {}, 1000);");

  const { manager, reports } = managerWithReports();
  const { jobId, promise } = manager.startWorkerJob({ type: "import", worker: file, metadata: { tabId: "tab_1" } });
  await new Promise((resolve) => setTimeout(resolve, 100));
  manager.cancel(jobId);
  await assert.rejects(promise);

  assert.deepEqual(reports, []);
});

test("a failing report callback cannot turn a worker failure into a second failure", async (t) => {
  const dir = tmp("tle-worker-bad-reporter-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = workerFile(dir, "throws.js", 'throw new Error("original failure");');

  const manager = new JobManager({
    safeSend: () => {},
    dbg: () => {},
    onWorkerFailure: () => { throw new Error("reporter is broken"); },
  });
  await assert.rejects(manager.startWorkerJob({ type: "import", worker: file }).promise, /original failure/);
});
