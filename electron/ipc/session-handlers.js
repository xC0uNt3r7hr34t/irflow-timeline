const path = require("path");
const fs = require("fs");
const fsp = require("fs/promises");
const { dialog, app, shell } = require("electron");
const { planImportPaths } = require("../parsers/ai-history-import");
const {
  defaultAiHistoryOpenPath,
  aiHistoryOpenDialogFilters,
} = require("../parsers/ai-history/open-dialog-paths");
const { openDialogOptions } = require("../utils/open-dialog");
const { dbg } = require("../logger");
const { authorizeAiArtifactPick, assertAiReadablePath } = require("../parsers/ai-history/path-auth");
const { isTleSessionPath, loadSessionFromPath, resolveSessionPath } = require("../session-file");
const {
  assertValidSessionPayload,
  writeSessionAtomic,
  readSessionWithBackup,
} = require("../utils/session-persistence");
const { diffTabTitle } = require("../db/diff-tabs");
const { listVolumes, invalidateVolumeCache } = require("../utils/volume-info");
const { resolveSessionTabs, remapUnderRoot } = require("../utils/session-path-resolver");

function sessionStatePath() {
  try { return path.join(app.getPath("userData"), "session-state.json"); } catch { return null; }
}

/** The .tle this workspace was last saved to or opened from, if it is still reachable. */
function loadLastSessionPath() {
  const statePath = sessionStatePath();
  if (!statePath) return null;
  try {
    const { lastSessionPath } = JSON.parse(fs.readFileSync(statePath, "utf8"));
    if (typeof lastSessionPath !== "string" || !lastSessionPath) return null;
    // A case folder that has been moved or unmounted would send the dialog somewhere
    // that no longer exists, so fall back to the generated default instead.
    return fs.existsSync(path.dirname(lastSessionPath)) ? lastSessionPath : null;
  } catch { return null; }
}

function rememberLastSessionPath(filePath) {
  const statePath = sessionStatePath();
  if (!statePath || !filePath) return;
  try { fs.writeFileSync(statePath, JSON.stringify({ lastSessionPath: filePath }), "utf8"); } catch {
    /* remembering the path is a convenience — never fail a save over it */
  }
}

/** Directory the save dialog should open in. Always a directory, never a file path. */
function asDialogDirectory(dirPath) {
  if (!dirPath) return null;
  return dirPath.endsWith(path.sep) ? dirPath : dirPath + path.sep;
}

/**
 * Where the save dialog opens. A full file path here is what broke saving onto a VHD or
 * other drive letter: on Windows, showSaveDialog seeded with an absolute file under
 * Documents returns a bad path once the examiner changes drives, so the write never lands
 * on the volume they picked. A directory (trailing separator) opens in a useful place and
 * still lets them change drives. The last-used case folder wins over Documents.
 */
function defaultSessionSavePath() {
  const remembered = loadLastSessionPath();
  if (remembered) {
    const dir = asDialogDirectory(path.dirname(remembered));
    if (dir) return dir;
  }
  for (const location of ["documents", "home"]) {
    try {
      const dir = asDialogDirectory(app.getPath(location));
      if (dir) return dir;
    } catch { /* not every platform defines every well-known location */ }
  }
  return "session.tle";
}

/**
 * Turn a filesystem error into something an examiner can act on. The raw message names
 * the internal temp file the atomic write was using, which reads like a bug report.
 */
function describeWriteFailure(err, target) {
  const dir = path.dirname(target);
  switch (err?.code) {
    case "EACCES":
    case "EPERM":
      return `Permission denied writing to ${dir}. Pick a folder you can write to, or reopen IRFlow with the rights to write there.`;
    case "EROFS":
      return `${dir} is on a read-only volume.`;
    case "ENOSPC":
      return `The volume holding ${dir} is full.`;
    case "EBUSY":
    case "ETXTBSY":
      return `${path.basename(target)} is in use by another program. Close it and save again.`;
    case "ENAMETOOLONG":
      return "That file name is too long for this filesystem.";
    default:
      return (err?.message || "Failed to write the session file")
        .replace(/'[^']*\.tmp'/g, `'${target}'`);
  }
}

function enqueuePlannedImports(planned, enqueueImport) {
  const scopePending = [];
  let enqueued = 0;
  for (const item of planned || []) {
    if (!item?.path || !fs.existsSync(item.path)) continue;
    if (item.needsScopeChoice) {
      scopePending.push({
        tool: item.scopeTool,
        target: item.scopeTarget || item.path,
        label: item.scopeLabel || item.scopeTool,
      });
      continue;
    }
    const accepted = enqueueImport(item.path, item.opts || {});
    if (accepted !== false) enqueued += 1;
  }
  return { enqueued, scopePending };
}

function applyClientAiScopeChoices(planned, items) {
  if (!Array.isArray(items) || !items.length) return planned;
  const choices = new Map();
  for (const item of items) {
    if (!item?.path || !item?.opts?.aiHistoryTool) continue;
    choices.set(`${path.resolve(item.path)}:${item.opts.aiHistoryTool}`, !!item.opts.aiHistoryIncludeSubagents);
  }
  return (planned || []).map((item) => {
    const tool = item?.opts?.aiHistoryTool;
    if (!item?.path || !tool) return item;
    const key = `${path.resolve(item.path)}:${tool}`;
    if (!choices.has(key)) return item;
    return {
      ...item,
      opts: {
        ...(item.opts || {}),
        aiHistoryIncludeSubagents: choices.get(key),
      },
      // The user has already resolved this scope prompt in the renderer; keep the
      // main-process-derived tool/path, only carry the boolean scope choice forward.
      needsScopeChoice: false,
    };
  });
}

async function openAuthorizedAiSource({ filePath, lineNumber } = {}, openPath = shell.openPath) {
  if (!filePath || typeof filePath !== "string") {
    return { __ipcError: true, message: "No source file path." };
  }

  let canonical;
  try {
    canonical = assertAiReadablePath(filePath);
  } catch (e) {
    return { __ipcError: true, message: e.message || "AI source path is not authorized." };
  }

  const err = await openPath(canonical);
  if (err) return { __ipcError: true, message: err };
  return { ok: true, lineNumber: lineNumber != null ? String(lineNumber) : "" };
}

function registerSessionHandlers(safeHandle, safeSend, ctx) {
  const { db, _activeWindow, enqueueImport, _loadRecentFiles, _saveRecentFiles, _rebuildMenu, _tabMeta, _pendingIndexTabs, nextTabId, updateController, jobManager, scheduleIndexBuild } = ctx;

  // A dropped/opened directory passes existsSync, so without this guard it reaches parseFile(),
  // matches no extension rule, and dies in parseCSVStream with a raw "EISDIR: illegal operation
  // on a directory". Directory ingest is not supported yet; say so instead of leaking errno.
  function isDirectorySafe(p) {
    try { return fs.statSync(p).isDirectory(); } catch { return false; }
  }

  function partitionUnsupportedDirectories(planned) {
    const supported = [];
    const skippedDirs = [];
    for (const item of planned || []) {
      if (isDirectorySafe(item?.path) && !item?.opts?.aiHistoryTool) {
        skippedDirs.push(item.path);
      } else {
        supported.push(item);
      }
    }
    return { supported, skippedDirs };
  }

  function notifySkippedDirectories(skippedDirs) {
    if (!skippedDirs.length) return;
    const names = skippedDirs.map((p) => path.basename(p));
    const label = names.length === 1 ? `"${names[0]}" is a folder` : `${names.length} folders were skipped`;
    safeSend("import-error", {
      error: `${label}. Folder import is not supported yet — open the individual files inside it (e.g. the .evtx files under Windows/System32/winevt/logs).`,
    });
  }

  // Open file dialog. File-only off macOS: a combined file+directory dialog collapses into
  // a folder picker there and loses the file-type filters. Nothing is lost by that — the
  // import planner rejects plain folders anyway, and every folder workflow (triage
  // collections, Sigma EVTX/rules directories, AI artifact roots) has its own picker that
  // knows what to do with the directory it is given.
  safeHandle("open-file-dialog", async () => {
    const options = openDialogOptions({
      properties: ["openFile", "openDirectory", "multiSelections"],
      prefer: "file",
      title: "Open File",
      buttonLabel: "Open",
      defaultPath: defaultAiHistoryOpenPath(),
      filters: aiHistoryOpenDialogFilters(),
    });
    // Logged so a stale build is provable from the debug log: a file dialog must show
    // "openFile" here. "openDirectory" means the running code predates the folder-picker fix.
    dbg("DIALOG", "open-file-dialog", {
      platform: process.platform,
      properties: options.properties,
      filterCount: (options.filters || []).length,
    });
    const result = await dialog.showOpenDialog(_activeWindow(), options);
    if (result.canceled) return null;
    for (const picked of result.filePaths || []) {
      if (picked) authorizeAiArtifactPick(picked);
    }
    const { supported, skippedDirs } = partitionUnsupportedDirectories(planImportPaths(result.filePaths));
    notifySkippedDirectories(skippedDirs);
    const { enqueued, scopePending } = enqueuePlannedImports(supported, enqueueImport);
    if (scopePending.length) return { scopePending };
    return enqueued > 0 ? true : null;
  });

  safeHandle("open-ai-source", async (_event, { filePath, lineNumber } = {}) => {
    return openAuthorizedAiSource({ filePath, lineNumber });
  });

  safeHandle("check-for-updates", async () => updateController.checkForUpdatesFromRenderer());
  safeHandle("install-update", async () => updateController.installUpdate());

  // Recent files
  safeHandle("get-recent-files", () => _loadRecentFiles());

  safeHandle("open-recent-file", (event, { filePath }) => {
    if (fs.existsSync(filePath)) {
      authorizeAiArtifactPick(filePath);
      const { supported, skippedDirs } = partitionUnsupportedDirectories(planImportPaths([filePath]));
      if (skippedDirs.length) {
        return { error: `"${path.basename(filePath)}" is a folder. Folder import is not supported yet — open the individual files inside it.` };
      }
      const { scopePending } = enqueuePlannedImports(supported, enqueueImport);
      if (scopePending.length) return { scopePending };
      return true;
    }
    // Remove stale entry
    const files = _loadRecentFiles().filter((f) => f !== filePath);
    _saveRecentFiles(files);
    _rebuildMenu();
    return { error: "File not found" };
  });

  safeHandle("clear-recent-files", () => {
    _saveRecentFiles([]);
    _rebuildMenu();
    return true;
  });

  // IOC matching
  safeHandle("load-ioc-file", async () => {
    const result = await dialog.showOpenDialog(_activeWindow(), openDialogOptions({
      properties: ["openFile"],
      filters: [
        { name: "IOC Files", extensions: ["txt", "csv", "ioc", "tsv", "xlsx", "xls"] },
        { name: "All Files", extensions: ["*"] },
      ],
      title: "Open IOC List",
    }));
    if (result.canceled || !result.filePaths.length) return null;
    const filePath = result.filePaths[0];
    const fileName = path.basename(filePath);
    const ext = path.extname(filePath).toLowerCase();
    // Common IOC value column names (lowercase for matching)
    const IOC_VALUE_HEADERS = new Set([
      "ioc_value", "ioc", "indicator", "value", "observable", "artifact",
      "indicator_value", "observable_value", "ioc_data", "data", "pattern",
    ]);

    // Detect IOC value column index from a header row
    function findIocColumn(headerRow) {
      if (!headerRow || headerRow.length === 0) return -1;
      for (let i = 0; i < headerRow.length; i++) {
        const h = String(headerRow[i]).trim().toLowerCase().replace(/[\s-]+/g, "_");
        if (IOC_VALUE_HEADERS.has(h)) return i;
      }
      return -1;
    }

    // Check if a row looks like a header (all cells are short non-IOC-like strings)
    function looksLikeHeader(row) {
      return row.length > 1 && row.every((c) => {
        const s = String(c).trim();
        return s.length < 30 && /^[a-zA-Z_\s-]+$/.test(s);
      });
    }

    try {
      if (ext === ".xlsx" || ext === ".xls") {
        const XLSX = require("xlsx");
        const wb = XLSX.readFile(filePath);
        const values = [];
        for (const sheetName of wb.SheetNames) {
          const sheet = wb.Sheets[sheetName];
          const rows = XLSX.utils.sheet_to_json(sheet, { header: 1, defval: "" });
          if (rows.length === 0) continue;
          // Try to detect structured data with a header row
          const iocCol = looksLikeHeader(rows[0]) ? findIocColumn(rows[0]) : -1;
          if (iocCol >= 0) {
            // Structured: extract only the IOC value column, skip header
            for (let r = 1; r < rows.length; r++) {
              const v = String(rows[r][iocCol] || "").trim();
              if (v) values.push(v);
            }
          } else {
            // Flat list or unknown structure: extract all cells
            for (const row of rows) {
              for (const cell of row) {
                const v = String(cell).trim();
                if (v) values.push(v);
              }
            }
          }
        }
        return { content: values.join("\n"), fileName };
      }
      // Plain text formats: .txt, .csv, .ioc, .tsv
      let raw = fs.readFileSync(filePath, "utf-8");
      if (ext === ".csv" || ext === ".tsv") {
        const delim = ext === ".tsv" ? "\t" : ",";
        const lines = raw.split(/\r?\n/);
        if (lines.length > 1) {
          const headerCells = lines[0].split(delim).map((c) => c.trim().replace(/^"|"$/g, ""));
          const iocCol = looksLikeHeader(headerCells) ? findIocColumn(headerCells) : -1;
          if (iocCol >= 0) {
            // Structured CSV/TSV: extract only IOC value column, skip header
            const values = [];
            for (let i = 1; i < lines.length; i++) {
              const cells = lines[i].split(delim).map((c) => c.trim().replace(/^"|"$/g, ""));
              const v = (cells[iocCol] || "").trim();
              if (v) values.push(v);
            }
            raw = values.join("\n");
          } else {
            // No recognized header: split all cells onto separate lines
            raw = lines.map((l) => l.split(delim).map((c) => c.trim().replace(/^"|"$/g, "")).join("\n")).join("\n");
          }
        }
      }
      return { content: raw, fileName };
    } catch (e) {
      return { error: e.message };
    }
  });

  // Close tab
  safeHandle("close-tab", (event, { tabId }) => {
    // Remove from pending index queue so deferred build doesn't fire on a closed DB
    const pendingIdx = _pendingIndexTabs.indexOf(tabId);
    if (pendingIdx !== -1) _pendingIndexTabs.splice(pendingIdx, 1);
    jobManager?.cancelWhere?.((job) => {
      const meta = job.metadata || {};
      return meta.tabId === tabId || (Array.isArray(meta.tabIds) && meta.tabIds.includes(tabId));
    });
    try {
      db.closeTab(tabId);
    } finally {
      // Always clean up metadata even if db.closeTab throws
      _tabMeta.delete(tabId);
    }
    return true;
  });

  // Sheet selection response (for multi-sheet XLSX) — route through queue
  safeHandle("select-sheet", (event, { filePath, tabId, fileName, sheetName }) => {
    enqueueImport(filePath, { tabId, sheetName, skipRecent: true });
  });

  safeHandle("select-table", (event, { filePath, tabId, fileName, tableName }) => {
    enqueueImport(filePath, { tabId, tableName, fileName, skipRecent: true, displayName: fileName });
  });

  safeHandle("select-tables-all", (event, { filePath, tables }) => {
    let baseName;
    try { baseName = decodeURIComponent(path.basename(filePath)); } catch { baseName = path.basename(filePath); }
    for (const t of tables || []) {
      enqueueImport(filePath, {
        tableName: t.name,
        displayName: `${baseName} [${t.name}]`,
        skipRecent: true,
      });
    }
  });

  // Merge multiple tabs into a single chronological timeline
  safeHandle("merge-tabs", async (event, { mergedTabId, sources }) => {
    try {
      safeSend("import-start", {
        tabId: mergedTabId,
        fileName: "Merged Timeline",
        filePath: "(merged)",
      });

      const result = await db.mergeTabs(mergedTabId, sources, (progress) => {
        safeSend("import-progress", {
          tabId: mergedTabId,
          rowsImported: progress.current,
          bytesRead: progress.current,
          totalBytes: progress.total,
          percent: progress.total > 0 ? Math.round((progress.current / progress.total) * 100) : 0,
        });
      });

      // Fetch initial window sorted by unified datetime
      const initialData = db.queryRows(mergedTabId, {
        offset: 0,
        limit: 5000,
        sortCol: "datetime",
        sortDir: "asc",
      });

      const emptyColumns = db.getEmptyColumns(mergedTabId);

      safeSend("import-complete", {
        tabId: mergedTabId,
        fileName: "Merged Timeline",
        headers: result.headers,
        rowCount: result.rowCount,
        tsColumns: result.tsColumns,
        numericColumns: result.numericColumns || [],
        initialRows: initialData.rows,
        totalFiltered: initialData.totalFiltered,
        emptyColumns,
      });

      // Build indexes + FTS (same worker-backed path as normal import flow)
      if (scheduleIndexBuild) scheduleIndexBuild(mergedTabId);

      return { success: true, rowCount: result.rowCount };
    } catch (err) {
      try { db.closeTab(mergedTabId); } catch (_) {}
      safeSend("import-error", {
        tabId: mergedTabId,
        fileName: "Merged Timeline",
        error: err.message,
      });
      return { success: false, error: err.message };
    }
  });

  // Diff two tabs into a result timeline (Added / Removed / Changed / Unchanged)
  safeHandle("diff-tabs", async (event, { diffTabId, spec }) => {
    const baselineName = spec?.baseline?.tabName || "Baseline";
    const compareName = spec?.compare?.tabName || "Compare";
    const fileName = diffTabTitle(baselineName, compareName);
    try {
      safeSend("import-start", {
        tabId: diffTabId,
        fileName,
        filePath: "(diff)",
      });

      const result = await db.diffTabs(diffTabId, spec, (progress) => {
        safeSend("import-progress", {
          tabId: diffTabId,
          rowsImported: progress.current,
          bytesRead: progress.current,
          totalBytes: progress.total,
          percent: progress.total > 0 ? Math.round((progress.current / progress.total) * 100) : 0,
          phase: progress.phase,
          statusDetail: progress.sourceName || progress.phase || "",
        });
      });

      const sortCol = (result.headers || []).includes("datetime") ? "datetime" : "_Diff";
      const initialData = db.queryRows(diffTabId, {
        offset: 0,
        limit: 5000,
        sortCol,
        sortDir: "asc",
      });
      const emptyColumns = db.getEmptyColumns(diffTabId);

      safeSend("import-complete", {
        tabId: diffTabId,
        fileName,
        headers: result.headers,
        rowCount: result.rowCount,
        tsColumns: result.tsColumns,
        numericColumns: result.numericColumns || [],
        initialRows: initialData.rows,
        totalFiltered: initialData.totalFiltered,
        emptyColumns,
        sourceFormat: "tab-diff",
        diffMeta: {
          kind: "tab-diff",
          baselineName,
          compareName,
          baselineTabId: spec?.baseline?.tabId || null,
          compareTabId: spec?.compare?.tabId || null,
          matchKeys: result.matchKeys || [],
          includeUnchanged: !!result.includeUnchanged,
          stats: result.stats || {},
          schemaDelta: result.schemaDelta || { onlyA: [], onlyB: [], common: [] },
        },
      });

      if (scheduleIndexBuild) scheduleIndexBuild(diffTabId);
      return { success: true, rowCount: result.rowCount, stats: result.stats };
    } catch (err) {
      try { db.closeTab(diffTabId); } catch (_) {}
      safeSend("import-error", {
        tabId: diffTabId,
        fileName,
        error: err.message,
      });
      return { success: false, error: err.message };
    }
  });

  // Session save
  //
  // Every outcome is reported back to the renderer. safeHandle turns a throw into a
  // resolved {__ipcError} value, so a handler that threw here — or returned a bare path
  // the caller ignored — was indistinguishable from a successful save: the examiner chose
  // a location, no file appeared, and nothing said why. Validation also runs before the
  // dialog so an unsaveable session is refused up front instead of after picking a path.
  safeHandle("save-session", async (event, { sessionData }) => {
    try {
      assertValidSessionPayload(sessionData);
    } catch (err) {
      dbg("SESSION", "Refusing to save an invalid session payload", { message: err?.message });
      return { error: `This session cannot be saved: ${err?.message || "invalid session payload"}` };
    }

    const result = await dialog.showSaveDialog(_activeWindow(), {
      title: "Save Session",
      defaultPath: defaultSessionSavePath(),
      filters: [{ name: "TLE Session", extensions: ["tle"] }],
    });
    if (result.canceled || !result.filePath) return { canceled: true };

    // Write exactly the path the dialog returned. Resolving or rewriting it is what sent
    // a drive-letter VHD save somewhere else (or nowhere): Windows already returns an
    // absolute path, and the native dialog is what adds .tle and confirms an overwrite.
    const target = result.filePath;
    const replaced = fs.existsSync(target);
    try {
      // A plain write to the chosen path, as the Windows build did before the v1.0.12
      // merge. writeSessionAtomic (sibling temp file + fsync + rename) fails on mounted
      // VHDs and similar drive-letter volumes that accept an ordinary write; it stays for
      // autosave, which only ever targets userData on the system drive.
      const json = JSON.stringify(sessionData, null, 2);
      await fsp.writeFile(target, json, "utf-8");
      const bytes = Buffer.byteLength(json, "utf8");
      rememberLastSessionPath(target);
      dbg("SESSION", "Session saved", { path: target, bytes, replaced });
      return { path: target, bytes, tabCount: sessionData.tabs.length, replaced };
    } catch (err) {
      dbg("SESSION", "Session save failed", { path: target, code: err?.code, message: err?.message });
      return { error: describeWriteFailure(err, target), path: target };
    }
  });

  // Session load
  safeHandle("load-session", async () => {
    const result = await dialog.showOpenDialog(_activeWindow(), openDialogOptions({
      properties: ["openFile"],
      filters: [{ name: "TLE Session", extensions: ["tle"] }],
    }));
    if (result.canceled || !result.filePaths.length) return null;
    try {
      const raw = fs.readFileSync(result.filePaths[0], "utf-8");
      const session = assertValidSessionPayload(JSON.parse(raw));
      // Saving after opening a case file should offer to write back to it.
      rememberLastSessionPath(result.filePaths[0]);
      return session;
    } catch (e) {
      return { error: e.message };
    }
  });

  safeHandle("load-session-from-path", async (_event, { filePath } = {}) => {
    if (!filePath || typeof filePath !== "string") {
      return { error: "No session file path provided." };
    }
    try {
      const raw = fs.readFileSync(filePath, "utf-8");
      const session = assertValidSessionPayload(JSON.parse(raw));
      rememberLastSessionPath(filePath);
      return session;
    } catch (e) {
      return { error: e.message };
    }
  });

  // Auto-save: write to a fixed path in userData, no dialog. Used by the
  // renderer's debounced auto-save effect to capture in-flight investigation
  // state so it survives crashes.
  const _autoSavePath = path.join(app.getPath("userData"), "autosave.tle");
  const _autoSaveBackupPath = `${_autoSavePath}.bak`;
  let _autoSaveWriteChain = Promise.resolve();
  safeHandle("auto-save-session", async (event, { sessionData }) => {
    try {
      assertValidSessionPayload(sessionData);
      const write = _autoSaveWriteChain
        .catch(() => {})
        .then(() => writeSessionAtomic(_autoSavePath, sessionData, { backupPath: _autoSaveBackupPath }));
      _autoSaveWriteChain = write;
      const saved = await write;
      return { ok: true, path: _autoSavePath, bytes: saved.bytes };
    } catch (e) {
      dbg("SESSION", "Autosave failed", { error: e?.message || String(e) });
      return { ok: false, error: e.message };
    }
  });

  // Read the auto-save file if present. Returns null if no autosave exists,
  // so the renderer can decide whether to offer restore.
  safeHandle("load-auto-save", async () => {
    try {
      const loaded = await readSessionWithBackup(_autoSavePath, _autoSaveBackupPath);
      if (loaded?.recoveredFromBackup) {
        dbg("SESSION", "Recovered autosave from backup", { sourcePath: loaded.sourcePath });
      }
      return loaded?.session || null;
    } catch (e) {
      dbg("SESSION", "Autosave recovery failed", { error: e?.message || String(e) });
      return { error: e.message };
    }
  });

  // Delete the auto-save file (after a successful restore or explicit dismiss).
  safeHandle("clear-auto-save", async () => {
    try {
      await Promise.all([
        fsp.rm(_autoSavePath, { force: true }),
        fsp.rm(_autoSaveBackupPath, { force: true }),
      ]);
      return { ok: true };
    } catch (e) {
      return { ok: false, error: e.message };
    }
  });

  // Import files by path (used for drag-and-drop)
  safeHandle("import-files", async (event, { filePaths, items } = {}) => {
    const planned = applyClientAiScopeChoices(planImportPaths(filePaths || []), items);
    const { supported, skippedDirs } = partitionUnsupportedDirectories(planned);
    notifySkippedDirectories(skippedDirs);
    const { enqueued, scopePending } = enqueuePlannedImports(supported, enqueueImport);
    return { imported: enqueued, skippedDirs, scopePending };
  });

  // Work out where each file in a saved session lives now. Resolution is by volume serial
  // number first, so a mounted image that came back under another drive letter is found
  // and a letter that now holds a different volume is not trusted. See
  // utils/session-path-resolver.js for the rules.
  const volumeLister = ctx.listVolumes || listVolumes;
  // Filesystem probes, overridable so drive-letter paths can be exercised off Windows.
  const pathProbe = ctx.pathProbe || {
    exists: (p) => { try { return fs.existsSync(p); } catch { return false; } },
    stat: (p) => {
      try { const st = fs.statSync(p); return { size: st.size, mtimeMs: st.mtimeMs }; } catch { return null; }
    },
  };
  safeHandle("resolve-session-paths", async (_event, { tabs, refresh } = {}) => {
    if (refresh) invalidateVolumeCache();
    const volumes = await volumeLister({ refresh: !!refresh });
    const { exists, stat } = pathProbe;
    const safeTabs = (Array.isArray(tabs) ? tabs : []).map((t) => ({
      filePath: typeof t?.filePath === "string" ? t.filePath : "",
      source: t?.source && typeof t.source === "object" ? t.source : null,
    }));
    return resolveSessionTabs(safeTabs, { volumes, exists, stat });
  });

  // Folder picker for "Locate missing files". Directory-only: a file+folder dialog
  // collapses into a folder picker on Windows anyway, and this one wants a folder.
  safeHandle("pick-relocation-root", async (_event, { title } = {}) => {
    const result = await dialog.showOpenDialog(_activeWindow(), openDialogOptions({
      properties: ["openDirectory"],
      title: typeof title === "string" && title ? title : "Locate the folder that holds these files",
      buttonLabel: "Use this folder",
    }));
    if (result.canceled || !result.filePaths?.length) return { canceled: true };
    return { path: result.filePaths[0] };
  });

  // Find each saved file under a folder the examiner picked for one volume.
  safeHandle("remap-session-paths", async (_event, { root, items } = {}) => {
    if (typeof root !== "string" || !root) return { error: "No folder was chosen." };
    const { exists } = pathProbe;
    return {
      items: (Array.isArray(items) ? items : []).map((item) => ({
        index: item?.index,
        path: typeof item?.relPath === "string" ? remapUnderRoot(item.relPath, root, exists) : null,
      })),
    };
  });

  // Import file for session restore (no dialog)
  safeHandle("import-file-for-restore", async (event, { filePath, sheetName, tableName }) => {
    if (isTleSessionPath(filePath)) {
      return { error: "Use session restore for .tle files, not file import." };
    }
    const resolved = resolveSessionPath(filePath);
    if (!fs.existsSync(resolved)) return { error: `File not found: ${filePath}` };
    const tabId = nextTabId();
    let fileName; try { fileName = decodeURIComponent(path.basename(resolved)); } catch { fileName = path.basename(resolved); }
    enqueueImport(resolved, {
      tabId,
      sheetName: sheetName || undefined,
      tableName: tableName || undefined,
      skipRecent: true,
    });
    return { tabId, fileName };
  });

  // ── Filter Presets (persistent storage) ─────────────────────────────
  const presetsPath = path.join(app.getPath("userData"), "filter-presets.json");
  const sigmaScanPresetsPath = path.join(app.getPath("userData"), "sigma-scan-presets.json");
  const piAnalystProfilePath = path.join(app.getPath("userData"), "process-inspector-profile.json");

  safeHandle("load-filter-presets", () => {
    try { return JSON.parse(fs.readFileSync(presetsPath, "utf-8")); }
    catch { return []; }
  });

  safeHandle("save-filter-presets", async (event, { presets }) => {
    await fsp.writeFile(presetsPath, JSON.stringify(presets, null, 2));
    return true;
  });

  safeHandle("load-sigma-scan-presets", () => {
    try {
      const presets = JSON.parse(fs.readFileSync(sigmaScanPresetsPath, "utf-8"));
      return Array.isArray(presets) ? presets : [];
    } catch {
      return [];
    }
  });

  safeHandle("save-sigma-scan-presets", async (event, { presets }) => {
    const safePresets = Array.isArray(presets) ? presets : [];
    await fsp.writeFile(sigmaScanPresetsPath, JSON.stringify(safePresets, null, 2));
    return true;
  });

  safeHandle("load-pi-analyst-profile", () => {
    try {
      const raw = JSON.parse(fs.readFileSync(piAnalystProfilePath, "utf-8"));
      return {
        version: 1,
        suppressions: Array.isArray(raw?.suppressions) ? raw.suppressions : [],
        baselines: Array.isArray(raw?.baselines) ? raw.baselines : [],
        updatedAt: raw?.updatedAt || null,
      };
    } catch {
      return { version: 1, suppressions: [], baselines: [], updatedAt: null };
    }
  });

  safeHandle("save-pi-analyst-profile", async (event, { profile }) => {
    const next = {
      version: 1,
      suppressions: Array.isArray(profile?.suppressions) ? profile.suppressions : [],
      baselines: Array.isArray(profile?.baselines) ? profile.baselines : [],
      updatedAt: new Date().toISOString(),
    };
    await fsp.writeFile(piAnalystProfilePath, JSON.stringify(next, null, 2));
    return next;
  });
}

module.exports = registerSessionHandlers;
module.exports._applyClientAiScopeChoices = applyClientAiScopeChoices;
module.exports._openAuthorizedAiSource = openAuthorizedAiSource;
