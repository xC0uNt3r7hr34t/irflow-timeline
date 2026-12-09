"use strict";

/**
 * crash-history.js — a record of failures that survives a restart.
 *
 * Until now a SQLite failure inside a worker thread went only to the debug log, the
 * fatal-recovery marker was deleted 30 seconds after the next successful start, and a
 * native crash inside better-sqlite3 killed the process before any JavaScript handler
 * could run — so after "it crashed and I had to restart" nothing was left to look at.
 *
 * Two pieces cover that:
 *   - an append-only history (crash-history.jsonl) of recorded incidents, including
 *     SQLite error codes, the tab and file involved, and the origin;
 *   - a run sentinel written at startup and removed on a clean quit. If it is still there
 *     at the next launch the previous run ended unexpectedly, even when no handler ran.
 *
 * Everything stays on this machine. Nothing here ever throws into a crash path.
 */

const fs = require("fs");
const path = require("path");

const HISTORY_FILE = "crash-history.jsonl";
const SENTINEL_FILE = "run-state.json";
const MAX_MESSAGE_CHARS = 1000;
const MAX_STACK_CHARS = 4000;
const DEFAULT_MAX_ENTRIES = 200;
const DEFAULT_DEDUPE_WINDOW_MS = 60_000;

// better-sqlite3 usually sets err.code, but errors that come back through a worker thread
// or a wrapped rejection often carry only the message.
const SQLITE_MESSAGE_CODES = [
  [/database disk image is malformed/i, "SQLITE_CORRUPT"],
  [/database or disk is full/i, "SQLITE_FULL"],
  [/disk i\/o error/i, "SQLITE_IOERR"],
  [/database is locked/i, "SQLITE_BUSY"],
  [/unable to open database file/i, "SQLITE_CANTOPEN"],
  [/attempt to write a readonly database/i, "SQLITE_READONLY"],
  [/file is not a database/i, "SQLITE_NOTADB"],
  [/connection is not open|database is closed/i, "DB_CLOSED"],
];

function classifySqliteError(err) {
  const code = typeof err?.code === "string" ? err.code : "";
  if (/^SQLITE_/.test(code)) return { isSqlite: true, code };
  const message = String(err?.message ?? err ?? "");
  for (const [pattern, mapped] of SQLITE_MESSAGE_CODES) {
    if (pattern.test(message)) return { isSqlite: true, code: mapped };
  }
  if (err?.name === "SqliteError") return { isSqlite: true, code: code || "SQLITE_ERROR" };
  return { isSqlite: false, code: null };
}

function clip(value, max) {
  const text = String(value ?? "");
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

function createCrashHistory({
  userDataPath,
  version = "",
  platform = process.platform,
  now = () => Date.now(),
  fsImpl = fs,
  maxEntries = DEFAULT_MAX_ENTRIES,
  dedupeWindowMs = DEFAULT_DEDUPE_WINDOW_MS,
} = {}) {
  if (!userDataPath) throw new Error("Crash history needs a userData path");
  const historyPath = path.join(userDataPath, HISTORY_FILE);
  const recentSignatures = new Map();

  function _lines() {
    try {
      return fsImpl.readFileSync(historyPath, "utf8").split("\n").filter(Boolean);
    } catch { return []; }
  }

  function _rotateIfNeeded() {
    try {
      const lines = _lines();
      if (lines.length <= maxEntries) return;
      const kept = lines.slice(-Math.floor(maxEntries / 2));
      fsImpl.writeFileSync(historyPath, `${kept.join("\n")}\n`, "utf8");
    } catch { /* history is best effort */ }
  }

  /**
   * @param {object} incident
   * @param {string} incident.origin  where it was seen, e.g. "uncaughtException", "worker:import"
   * @param {unknown} [incident.error] the error, or a string
   * @param {string} [incident.message] used when there is no error object
   * @param {string} [incident.tabId]
   * @param {string} [incident.filePath]
   * @param {string} [incident.jobType]
   * @param {boolean} [incident.fatal]  the process is going down; never deduplicated
   * @param {boolean} [incident.relaunching]
   * @returns {object|null} the stored entry, or null when it was a repeat of a recent one
   */
  function record(incident = {}) {
    try {
      const error = incident.error;
      const message = clip(error?.message ?? error ?? incident.message ?? "Unknown error", MAX_MESSAGE_CHARS);
      const sqlite = classifySqliteError(error ?? { message });
      const time = now();

      const signature = [incident.origin, sqlite.code || message.slice(0, 120), incident.tabId || ""].join("|");
      if (!incident.fatal) {
        const last = recentSignatures.get(signature);
        if (last !== undefined && time - last < dedupeWindowMs) return null;
      }
      recentSignatures.set(signature, time);

      const entry = {
        time,
        iso: new Date(time).toISOString(),
        version,
        platform,
        origin: String(incident.origin || "unknown"),
        fatal: Boolean(incident.fatal),
        relaunching: incident.relaunching === undefined ? null : Boolean(incident.relaunching),
        message,
        stack: error?.stack ? clip(error.stack, MAX_STACK_CHARS) : "",
        sqliteCode: sqlite.code,
        tabId: incident.tabId || null,
        filePath: incident.filePath || null,
        jobType: incident.jobType || null,
      };

      fsImpl.mkdirSync(path.dirname(historyPath), { recursive: true });
      fsImpl.appendFileSync(historyPath, `${JSON.stringify(entry)}\n`, "utf8");
      _rotateIfNeeded();
      return entry;
    } catch {
      return null;
    }
  }

  /** Newest first. */
  function readRecent(limit = 50) {
    const entries = [];
    for (const line of _lines()) {
      try { entries.push(JSON.parse(line)); } catch { /* skip a torn line */ }
    }
    return entries.slice(-limit).reverse();
  }

  return { record, readRecent, historyPath };
}

/**
 * Marks "this run is in progress". Written at startup and removed on a clean quit, so a
 * leftover file at the next launch means the previous run did not end cleanly — which is
 * the only signal available for a native crash that no JavaScript handler can observe.
 */
function createRunSentinel({
  userDataPath,
  version = "",
  pid = process.pid,
  now = () => Date.now(),
  fsImpl = fs,
} = {}) {
  if (!userDataPath) throw new Error("Run sentinel needs a userData path");
  const statePath = path.join(userDataPath, SENTINEL_FILE);

  function begin() {
    let previous = null;
    try { previous = JSON.parse(fsImpl.readFileSync(statePath, "utf8")); } catch { /* none, or unreadable */ }
    try {
      fsImpl.mkdirSync(path.dirname(statePath), { recursive: true });
      fsImpl.writeFileSync(statePath, JSON.stringify({ pid, startedAt: now(), version }), "utf8");
    } catch { /* never block startup on this */ }
    return previous && Number.isFinite(previous.startedAt) ? previous : null;
  }

  function end() {
    try { fsImpl.unlinkSync(statePath); } catch { /* already gone */ }
  }

  return { begin, end, statePath };
}

/** Crashpad dump files written at or after `sinceMs`. Looks two folders deep. */
function countCrashDumps(dir, sinceMs, fsImpl = fs) {
  if (!dir) return 0;
  let count = 0;
  const walk = (current, depth) => {
    let entries;
    try { entries = fsImpl.readdirSync(current, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (depth < 2) walk(full, depth + 1);
      } else if (/\.dmp$/i.test(entry.name)) {
        try { if (fsImpl.statSync(full).mtimeMs >= sinceMs) count += 1; } catch { /* vanished */ }
      }
    }
  };
  walk(dir, 0);
  return count;
}

/**
 * What to tell the examiner at launch. `previous` is what the sentinel found; incidents are
 * the history entries recorded since that run started. A previous run with no incidents
 * ended without any handler running, which is what a native crash looks like.
 */
function buildPreviousRunNotice({ previous, incidents = [], dumpCount = 0, historyPath = "" }) {
  if (!previous) return null;
  const since = incidents.filter((e) => Number.isFinite(e.time) && e.time >= previous.startedAt);
  return {
    startedAt: previous.startedAt,
    version: previous.version || "",
    recorded: since.length > 0,
    incidents: since.slice(0, 5),
    sqlite: since.some((e) => e.sqliteCode),
    dumpCount,
    historyPath,
  };
}

module.exports = {
  HISTORY_FILE,
  SENTINEL_FILE,
  classifySqliteError,
  createCrashHistory,
  createRunSentinel,
  countCrashDumps,
  buildPreviousRunNotice,
};
