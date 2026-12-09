"use strict";

/**
 * session-path-resolver.js — find a session's source files again after drives moved.
 *
 * Each saved tab carries the path it was opened from plus, when it was captured, a source
 * descriptor naming the volume it lived on (see volume-info.js). Restoring by the saved
 * drive letter alone breaks when a mounted image returns under another letter, and is
 * worse when the old letter now holds a *different* volume. So files are matched to
 * volumes by serial number and resolved one volume at a time:
 *
 *   - serial found once   -> use that volume's current letter, silently if it changed
 *   - serial found twice  -> two copies of one image are mounted; ask
 *   - serial not mounted  -> the volume is offline; ask (never guess a path on a fixed disk)
 *   - no serial recorded  -> an older session; fall back to the saved letter, then to the
 *                            same relative path on mounted drives that are not fixed disks
 *
 * A file that is found but whose size or modified time no longer matches what was analysed
 * is reported rather than loaded silently: evidence that changed underneath a case matters.
 *
 * Pure: the mounted volumes, existence check and stat are passed in, so every branch is
 * testable without Windows.
 */

const path = require("path");
const { splitDrivePath, KINDS } = require("./volume-info");

const STATUS = Object.freeze({
  OK: "ok",
  RELOCATED: "relocated",
  RELOCATED_UNVERIFIED: "relocated-unverified",
  CHANGED: "changed",
  MISSING_FILE: "missing-file",
  VOLUME_OFFLINE: "volume-offline",
  AMBIGUOUS: "ambiguous",
});

/** Statuses that need an answer from the examiner before the file can be opened. */
const NEEDS_ACTION = new Set([STATUS.CHANGED, STATUS.MISSING_FILE, STATUS.VOLUME_OFFLINE, STATUS.AMBIGUOUS]);

// FAT-family timestamps have two second resolution, and some mounters round differently.
const MTIME_TOLERANCE_MS = 2000;

// A legacy session has no volume identity, so a path-tail match on these is only a guess.
// Fixed disks and network shares are expected to keep their letter and are never guessed at.
const GUESSABLE_KINDS = new Set([KINDS.VIRTUAL, KINDS.EXTERNAL, KINDS.UNKNOWN]);

function drivePath(letter, relPath) {
  return `${letter}:\\${relPath}`;
}

function groupKeyFor(drive, serial) {
  return serial ? `serial:${serial}` : `letter:${drive}`;
}

function integrityProblem(tab, resolvedPath, stat) {
  const src = tab?.source;
  if (!src || src.sourceSize == null) return null;
  let st = null;
  try { st = stat(resolvedPath); } catch { st = null; }
  if (!st) return null;
  if (Number.isFinite(src.sourceSize) && st.size !== src.sourceSize) {
    return `This file is ${st.size.toLocaleString()} bytes now; it was ${src.sourceSize.toLocaleString()} bytes when it was analysed.`;
  }
  if (Number.isFinite(src.sourceMtimeMs) && Number.isFinite(st.mtimeMs)
    && Math.abs(st.mtimeMs - src.sourceMtimeMs) > MTIME_TOLERANCE_MS) {
    return "This file's modified time differs from when it was analysed.";
  }
  return null;
}

/** Decide which mounted volume a saved volume maps to, once per volume. */
function resolveVolume({ drive, saved }, volumes) {
  const serial = saved?.serial || null;
  const atSavedLetter = volumes.find((v) => v.letter === drive) || null;

  // Without a serial, or with no way to list volumes at all, identity cannot be checked.
  if (!serial || volumes.length === 0) {
    return { state: "legacy", letter: drive, atSavedLetter };
  }

  const matches = volumes.filter((v) => v.serial === serial);
  if (matches.length === 1) {
    return { state: matches[0].letter === drive ? "same" : "moved", letter: matches[0].letter, volume: matches[0] };
  }
  if (matches.length > 1) {
    return { state: "ambiguous", candidates: matches.map((v) => v.letter) };
  }
  const reason = atSavedLetter
    ? `${drive}: now holds a different volume${atSavedLetter.label ? ` ("${atSavedLetter.label}")` : ""}, not the one this file was on.`
    : `${drive}: is not mounted.`;
  return { state: "offline", reason, atSavedLetter };
}

function tailCandidates(drive, relPath, volumes, exists) {
  const out = [];
  for (const v of volumes) {
    if (v.letter === drive) continue;
    if (!GUESSABLE_KINDS.has(v.kind)) continue;
    const candidate = drivePath(v.letter, relPath);
    if (exists(candidate)) out.push({ path: candidate, letter: v.letter, label: v.label || "" });
  }
  return out;
}

function describeGroup(key, drive, saved) {
  return {
    key,
    drive,
    serial: saved?.serial || null,
    label: saved?.label || "",
    kind: saved?.kind || KINDS.UNKNOWN,
    fileSystem: saved?.fileSystem || "",
    items: [],
    state: "ok",
    reason: "",
    candidates: [],
  };
}

/**
 * @param {Array<{filePath:string, source?:object}>} tabs  saved session tabs, in order
 * @param {{volumes:Array, exists:(p:string)=>boolean, stat:(p:string)=>({size:number,mtimeMs:number}|null)}} ctx
 * @returns {{results:Array, groups:Array, relocated:Array}}
 */
function resolveSessionTabs(tabs, { volumes = [], exists, stat }) {
  const results = [];
  const groups = new Map();
  const volumeDecisions = new Map();
  const relocated = new Map();

  (tabs || []).forEach((tab, index) => {
    const savedPath = String(tab?.filePath || "");
    const split = splitDrivePath(savedPath);
    const base = { index, savedPath, path: savedPath, status: STATUS.OK, groupKey: null, reason: "", candidates: [] };

    if (!split) {
      // Not a drive path (merged/diff tabs, UNC, POSIX): nothing to relocate; the import
      // itself reports a file that is not there.
      results.push(base);
      return;
    }

    const saved = tab?.source?.volume || null;
    const key = groupKeyFor(split.drive, saved?.serial);
    base.groupKey = key;
    if (!groups.has(key)) groups.set(key, describeGroup(key, split.drive, saved));
    const group = groups.get(key);

    if (!volumeDecisions.has(key)) {
      volumeDecisions.set(key, resolveVolume({ drive: split.drive, saved }, volumes));
    }
    const decision = volumeDecisions.get(key);
    const relPath = split.relPath;

    const finish = (status, resolvedPath, extra = {}) => {
      const entry = { ...base, status, path: resolvedPath ?? savedPath, ...extra };
      results.push(entry);
      if (NEEDS_ACTION.has(status)) {
        group.items.push(index);
        group.state = status;
        if (extra.reason && !group.reason) group.reason = extra.reason;
        if (extra.candidates?.length) group.candidates = extra.candidates;
      }
      return entry;
    };

    const checkIntegrity = (status, candidatePath) => {
      const problem = integrityProblem(tab, candidatePath, stat);
      if (problem) return finish(STATUS.CHANGED, candidatePath, { reason: problem });
      return finish(status, candidatePath);
    };

    if (decision.state === "same" || decision.state === "moved") {
      const candidatePath = drivePath(decision.letter, relPath);
      if (!exists(candidatePath)) {
        finish(STATUS.MISSING_FILE, candidatePath, {
          reason: `The volume is mounted as ${decision.letter}: but ${relPath} is not on it.`,
        });
        return;
      }
      if (decision.state === "moved") {
        const noteKey = `${split.drive}>${decision.letter}`;
        const note = relocated.get(noteKey) || { from: split.drive, to: decision.letter, label: decision.volume?.label || saved?.label || "", count: 0 };
        note.count += 1;
        relocated.set(noteKey, note);
        checkIntegrity(STATUS.RELOCATED, candidatePath);
        return;
      }
      checkIntegrity(STATUS.OK, candidatePath);
      return;
    }

    if (decision.state === "ambiguous") {
      finish(STATUS.AMBIGUOUS, null, {
        reason: "More than one mounted volume has this serial number, which happens when copies of the same image are mounted.",
        candidates: decision.candidates.map((letter) => ({ path: drivePath(letter, relPath), letter, label: "" })),
      });
      return;
    }

    if (decision.state === "offline") {
      finish(STATUS.VOLUME_OFFLINE, null, { reason: decision.reason });
      return;
    }

    // Legacy: saved letter first, then the same relative path on drives that may have moved.
    if (exists(savedPath)) {
      checkIntegrity(STATUS.OK, savedPath);
      return;
    }
    const found = tailCandidates(split.drive, relPath, volumes, exists);
    if (found.length === 1) {
      const noteKey = `${split.drive}>${found[0].letter}`;
      const note = relocated.get(noteKey) || { from: split.drive, to: found[0].letter, label: found[0].label, count: 0, unverified: true };
      note.count += 1;
      relocated.set(noteKey, note);
      checkIntegrity(STATUS.RELOCATED_UNVERIFIED, found[0].path);
      return;
    }
    if (found.length > 1) {
      finish(STATUS.AMBIGUOUS, null, {
        reason: "This path exists on more than one mounted drive.",
        candidates: found,
      });
      return;
    }
    if (decision.atSavedLetter) {
      finish(STATUS.MISSING_FILE, savedPath, { reason: `${split.drive}: is mounted but ${relPath} is not on it.` });
    } else {
      finish(STATUS.VOLUME_OFFLINE, null, { reason: `${split.drive}: is not mounted.` });
    }
  });

  return {
    results,
    groups: [...groups.values()].filter((g) => g.items.length > 0),
    relocated: [...relocated.values()],
  };
}

/**
 * The examiner pointed at a folder that holds the files from one volume. The saved path
 * may have been several folders deeper or shallower than where it now sits, so try the
 * saved relative path with progressively fewer leading folders.
 */
function remapUnderRoot(relPath, root, exists) {
  const useWin = /^[A-Za-z]:|^\\\\/.test(String(root || ""));
  const join = useWin ? path.win32.join : path.join;
  const segments = String(relPath || "").split(/[\\/]+/).filter(Boolean);
  for (let i = 0; i < segments.length; i++) {
    const candidate = join(root, ...segments.slice(i));
    if (exists(candidate)) return candidate;
  }
  return null;
}

module.exports = {
  STATUS,
  NEEDS_ACTION,
  resolveSessionTabs,
  remapUnderRoot,
};
