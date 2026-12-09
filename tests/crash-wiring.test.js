"use strict";

// main.js cannot be loaded outside Electron, so the places that feed the crash history are
// pinned at the source level. Each of these is easy to lose in a merge and silent when
// lost: nothing fails, the history is just quietly empty after the next crash.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const read = (...p) => fs.readFileSync(path.join(__dirname, "..", ...p), "utf8");
const main = read("electron", "main.js");
const preload = read("electron", "preload.js");
const app = read("src", "App.jsx");

test("the run sentinel is started once the app is ready and cleared on a clean quit", () => {
  assert.match(main, /app\.whenReady\(\)[\s\S]*runSentinel\.begin\(\)/);
  assert.match(main, /app\.on\("before-quit",[\s\S]{0,120}runSentinel\.end\(\)/);
  assert.match(main, /on\("session-end",[\s\S]{0,60}runSentinel\.end\(\)/, "a Windows logoff is not a crash");
});

test("a second instance that is about to quit does not overwrite the sentinel", () => {
  assert.match(main, /_isSecondInstance = true/);
  assert.match(main, /if \(!_isSecondInstance\)[\s\S]{0,200}runSentinel\.begin\(\)/);
});

test("every observed failure path reaches the history", () => {
  assert.match(main, /createFatalRecovery\(\{[\s\S]*crashHistory,[\s\S]*\}\)/, "fatal recovery is given the history");
  assert.match(main, /new JobManager\(\{[\s\S]*onWorkerFailure:/, "worker failures are reported");
  assert.match(main, /child-process-gone[\s\S]{0,200}crashHistory\.record/, "GPU and utility process exits are recorded");
  assert.match(main, /classifySqliteError\(err\)\.isSqlite[\s\S]{0,200}reportIncident/, "SQLite errors thrown in IPC handlers are recorded");
});

test("a tab-level SQLite failure is announced to the renderer", () => {
  assert.match(main, /safeSend\("db-incident"/);
  assert.match(app, /tle\.onDbIncident/);
  assert.match(app, /dbIncidentSeenRef/, "once per tab, not once per failing query");
});

test("the launch notice and the history are reachable from the renderer", () => {
  for (const channel of ["get-previous-run-notice", "get-crash-history", "show-crash-history-folder"]) {
    assert.ok(main.includes(`safeHandle("${channel}"`), `${channel} is not registered`);
    assert.ok(preload.includes(`"${channel}"`), `${channel} is not exposed by preload`);
  }
  assert.match(app, /getPreviousRunNotice/);
  assert.match(app, /onTriggerCrashHistory/);
  assert.match(read("electron", "menu.js"), /trigger-crash-history/);
});

test("the notice is requested only after the renderer's listeners are attached", () => {
  const ready = app.indexOf("tle.rendererReady?.()");
  const notice = app.indexOf("tle.getPreviousRunNotice");
  assert.ok(ready !== -1 && notice !== -1);
  assert.ok(ready < notice, "ask for the notice after announcing readiness");
});
