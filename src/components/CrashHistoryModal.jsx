import { useEffect, useState } from "react";
import useUIStore from "../store/useUIStore.js";
import { Overlay } from "./InlineModals.jsx";

/**
 * Crash history. Opens two ways: automatically at launch when the previous run did not end
 * cleanly (modal.notice is set), and from Help > Crash History at any time.
 *
 * Everything shown is read from a file on this machine; nothing is sent anywhere. "Copy
 * details" puts a plain-text summary on the clipboard so it can be shared deliberately.
 */

const SQLITE_HINTS = {
  SQLITE_CORRUPT: "The temporary database for a tab was damaged. Re-import that file.",
  SQLITE_IOERR: "The disk reported an I/O error. Check the temp storage volume and cable or mount.",
  SQLITE_FULL: "The volume holding the temporary database is full.",
  SQLITE_CANTOPEN: "The temporary database could not be opened. The temp folder may have been removed.",
  SQLITE_READONLY: "The temporary database was read-only.",
  SQLITE_BUSY: "The database was locked by another operation.",
  DB_CLOSED: "A tab's database was closed while it was still being used.",
};

function when(ms) {
  try { return new Date(ms).toLocaleString(); } catch { return String(ms); }
}

function summarise(notice, entries, historyPath) {
  const lines = [];
  if (notice) {
    lines.push(`Previous run started ${when(notice.startedAt)}${notice.version ? ` (v${notice.version})` : ""} and did not exit cleanly.`);
    lines.push(notice.recorded
      ? "An error was recorded."
      : "No error was recorded before it ended.");
    if (notice.dumpCount) lines.push(`${notice.dumpCount} crash dump file(s) were written.`);
    lines.push("");
  }
  for (const e of entries) {
    lines.push(`${when(e.time)}  ${e.origin}${e.sqliteCode ? `  [${e.sqliteCode}]` : ""}${e.fatal ? "  (fatal)" : ""}`);
    lines.push(`  ${e.message}`);
    if (e.filePath) lines.push(`  file: ${e.filePath}`);
    if (e.tabId) lines.push(`  tab: ${e.tabId}`);
    if (e.jobType) lines.push(`  job: ${e.jobType}`);
  }
  if (historyPath) lines.push("", `Log: ${historyPath}`);
  return lines.join("\n");
}

export default function CrashHistoryModal({ th, ms, tle }) {
  const modal = useUIStore((s) => s.modal);
  const setModal = useUIStore((s) => s.setModal);
  const notice = modal?.notice || null;
  const [entries, setEntries] = useState(null);
  const [historyPath, setHistoryPath] = useState("");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let live = true;
    tle?.getCrashHistory?.().then((r) => {
      if (!live || !r || r.__ipcError) return;
      setEntries(r.entries || []);
      setHistoryPath(r.historyPath || "");
    }).catch(() => { if (live) setEntries([]); });
    return () => { live = false; };
  }, [tle]);

  const shown = entries || [];
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(summarise(notice, shown, historyPath));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch { /* clipboard can be unavailable; the log file is still there */ }
  };

  const row = { border: `1px solid ${th.btnBorder}`, borderRadius: 8, padding: "8px 10px", marginBottom: 8, background: th.bgInput };

  return (
    <Overlay th={th} label={notice ? "IRFlow closed unexpectedly" : "Crash history"}>
      <h3 style={ms.mh}>{notice ? "IRFlow closed unexpectedly last time" : "Crash history"}</h3>

      {notice && (
        <div style={{ ...row, borderColor: th.warning }}>
          <div style={{ color: th.text, fontSize: 12, lineHeight: 1.5 }}>
            The run that started {when(notice.startedAt)}{notice.version ? ` (v${notice.version})` : ""} did not exit cleanly.
            {notice.recorded
              ? " The error it recorded is listed below."
              : " It ended without recording an error, which is typical of a native crash, for example inside the SQLite library."}
          </div>
          {notice.dumpCount > 0 && (
            <div style={{ color: th.textDim, fontSize: 11, marginTop: 4 }}>
              {notice.dumpCount} crash dump file{notice.dumpCount === 1 ? "" : "s"} written since then.
            </div>
          )}
          <div style={{ color: th.textDim, fontSize: 11, marginTop: 4 }}>
            If an auto-saved session is available it is offered on the start screen.
          </div>
        </div>
      )}

      {entries === null && <p style={{ color: th.textMuted, fontSize: 12 }}>Loading…</p>}
      {entries !== null && shown.length === 0 && (
        <p style={{ color: th.textMuted, fontSize: 12 }}>No failures have been recorded.</p>
      )}

      <div style={{ maxHeight: 320, overflow: "auto" }}>
        {shown.map((e, i) => (
          <div key={`${e.time}-${i}`} style={row}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 8, fontSize: 11 }}>
              <span style={{ color: th.text, fontWeight: 600 }}>{e.origin}{e.fatal ? " · fatal" : ""}</span>
              <span style={{ color: th.textMuted }}>{when(e.time)}</span>
            </div>
            {e.sqliteCode && (
              <div style={{ color: th.warning, fontSize: 11, marginTop: 3 }}>
                {e.sqliteCode}{SQLITE_HINTS[e.sqliteCode] ? ` — ${SQLITE_HINTS[e.sqliteCode]}` : ""}
              </div>
            )}
            <div style={{ color: th.textDim, fontSize: 11, marginTop: 3, wordBreak: "break-word" }}>{e.message}</div>
            {(e.filePath || e.tabId || e.jobType) && (
              <div style={{ color: th.textMuted, fontSize: 10, marginTop: 3, wordBreak: "break-all" }}>
                {[e.filePath, e.tabId && `tab ${e.tabId}`, e.jobType && `job ${e.jobType}`].filter(Boolean).join(" · ")}
              </div>
            )}
          </div>
        ))}
      </div>

      <div style={{ display: "flex", justifyContent: "space-between", gap: 8, marginTop: 12, flexWrap: "wrap" }}>
        <div style={{ display: "flex", gap: 8 }}>
          <button type="button" onClick={copy} style={ms.bs}>{copied ? "Copied" : "Copy details"}</button>
          <button type="button" onClick={() => tle?.showCrashHistoryFolder?.()} style={ms.bs}>Open log folder</button>
        </div>
        <button type="button" onClick={() => setModal(null)} style={ms.bp}>Close</button>
      </div>
    </Overlay>
  );
}
