import { useState } from "react";
import useUIStore from "../store/useUIStore.js";
import { Overlay } from "./InlineModals.jsx";

/**
 * Locate missing files — shown when a session or auto-recovery references files whose
 * volume is not where it was saved. Questions are asked per volume, not per file: a
 * session can mix a mounted image (whose drive letter changes) with a raw evidence drive
 * (which does not), and each needs its own answer.
 *
 * Props: th, ms (modal styles), tle (preload bridge), onFinish(paths) where paths is one
 * entry per saved tab — a path to open, or null to skip that file.
 */

const KIND_WORDS = {
  virtual: "mounted image",
  external: "external or evidence drive",
  fixed: "internal disk",
  network: "network drive",
  unknown: "drive",
};

function relPathOf(tab) {
  return tab?.source?.relPath || String(tab?.filePath || "").replace(/^[A-Za-z]:[\\/]/, "");
}

function baseName(p) {
  return String(p || "").split(/[\\/]/).filter(Boolean).pop() || String(p || "");
}

/** What to do about a volume, in words the examiner can act on. */
function groupGuidance(group) {
  if (group.state === "ambiguous") return "Pick which mounted copy to use.";
  if (group.state === "changed") return "These files differ from when they were analysed. Load them only if that is expected.";
  if (group.state === "missing-file") return "The volume is mounted but these files are not on it. Choose the folder that holds them, or skip.";
  if (group.kind === "virtual") return "Mount the image again, then press Retry. It does not need the same drive letter.";
  if (group.kind === "external" || group.kind === "fixed") return "Reconnect the drive, then press Retry. It will be matched by its volume, not its drive letter.";
  return "Mount the volume, then press Retry, or choose the folder that holds these files.";
}

export default function LocateFilesModal({ th, ms, tle, onFinish }) {
  const modal = useUIStore((s) => s.modal);
  const setModal = useUIStore((s) => s.setModal);
  const [busyKey, setBusyKey] = useState(null);
  const [notes, setNotes] = useState({});

  const { tabs = [], results = [], groups = [], decisions = {} } = modal || {};
  const patch = (next) => setModal((prev) => (prev?.type === "locateFiles" ? { ...prev, ...next } : prev));
  const setDecisions = (updates) => setModal((prev) => (
    prev?.type === "locateFiles" ? { ...prev, decisions: { ...prev.decisions, ...updates } } : prev
  ));
  const note = (key, text) => setNotes((prev) => ({ ...prev, [key]: text }));

  const retry = async () => {
    setBusyKey("*");
    try {
      const r = await tle.resolveSessionPaths(tabs.map(({ filePath, source }) => ({ filePath, source })), { refresh: true });
      if (r?.results) patch({ results: r.results, groups: r.groups || [], decisions: {} });
      setNotes({});
    } finally { setBusyKey(null); }
  };

  const chooseFolder = async (group) => {
    setBusyKey(group.key);
    try {
      const pick = await tle.pickRelocationRoot(`Locate the folder that holds the files from ${group.label || `${group.drive}:`}`);
      if (!pick?.path) return;
      const r = await tle.remapSessionPaths(pick.path, group.items.map((index) => ({ index, relPath: relPathOf(tabs[index]) })));
      const found = {};
      let hits = 0;
      for (const item of r?.items || []) {
        if (item.path) { found[item.index] = item.path; hits += 1; }
      }
      setDecisions(found);
      note(group.key, hits === group.items.length
        ? `Found all ${hits} file${hits === 1 ? "" : "s"} in that folder.`
        : `Found ${hits} of ${group.items.length} in that folder. The rest will be skipped unless you choose another folder.`);
    } finally { setBusyKey(null); }
  };

  const chooseCandidate = (group, letter) => {
    const updates = {};
    for (const index of group.items) {
      updates[index] = results[index]?.candidates?.find((c) => c.letter === letter)?.path ?? null;
    }
    setDecisions(updates);
  };

  const loadAnyway = (group) => {
    const updates = {};
    for (const index of group.items) {
      if (results[index]?.status === "changed") updates[index] = results[index].path;
    }
    setDecisions(updates);
  };

  const skip = (group) => {
    const updates = {};
    for (const index of group.items) updates[index] = null;
    setDecisions(updates);
  };

  const finish = () => {
    const paths = results.map((r, index) => {
      const needsAnswer = groups.some((g) => g.items.includes(index));
      if (!needsAnswer) return r.path;
      return decisions[index] || null;
    });
    onFinish?.(paths);
    setModal(null);
  };

  const cancel = () => {
    onFinish?.(null);
    setModal(null);
  };

  const btn = { ...ms.bsm };
  const letters = (group) => [...new Set(group.items.flatMap((i) => (results[i]?.candidates || []).map((c) => c.letter)))];

  return (
    <Overlay th={th} label="Locate missing files">
      <h3 style={ms.mh}>Locate missing files</h3>
      <p style={{ color: th.textDim, fontSize: 12, margin: "0 0 12px", lineHeight: 1.5 }}>
        Some files in this session are not where they were saved. Files are matched by the volume they came from, not by drive letter.
      </p>

      {groups.map((group) => {
        const located = group.items.filter((i) => decisions[i]).length;
        const skipped = group.items.filter((i) => decisions[i] === null).length;
        const candidateLetters = letters(group);
        const hasChanged = group.items.some((i) => results[i]?.status === "changed");
        const busy = busyKey === group.key || busyKey === "*";
        const title = group.label || (group.serial ? `Volume ${group.serial}` : `Drive ${group.drive}:`);
        return (
          <div key={group.key} style={{ border: `1px solid ${th.btnBorder}`, borderRadius: 8, padding: "10px 12px", marginBottom: 10, background: th.bgInput }}>
            <div style={{ color: th.text, fontSize: 13, fontWeight: 600 }}>
              {title} <span style={{ color: th.textMuted, fontWeight: 400, fontSize: 11 }}>
                was {group.drive}: · {KIND_WORDS[group.kind] || KIND_WORDS.unknown}{group.serial ? ` · serial ${group.serial}` : ""}
              </span>
            </div>
            {group.reason && <div style={{ color: th.warning, fontSize: 11, marginTop: 4, lineHeight: 1.45 }}>{group.reason}</div>}
            <div style={{ color: th.textDim, fontSize: 11, marginTop: 4, lineHeight: 1.45 }}>{groupGuidance(group)}</div>
            <div style={{ color: th.textMuted, fontSize: 11, marginTop: 6 }}>
              {group.items.length} file{group.items.length === 1 ? "" : "s"}: {group.items.slice(0, 3).map((i) => baseName(tabs[i]?.filePath)).join(", ")}
              {group.items.length > 3 ? `, +${group.items.length - 3} more` : ""}
            </div>
            {(located > 0 || skipped > 0 || notes[group.key]) && (
              <div style={{ color: located > 0 ? th.success : th.textMuted, fontSize: 11, marginTop: 4 }}>
                {notes[group.key] || (located > 0 ? `${located} of ${group.items.length} ready to open.` : "Skipped.")}
              </div>
            )}
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 8 }}>
              <button type="button" disabled={busy} onClick={retry} style={btn}>Retry</button>
              <button type="button" disabled={busy} onClick={() => chooseFolder(group)} style={btn}>Choose folder…</button>
              {candidateLetters.map((letter) => (
                <button key={letter} type="button" disabled={busy} onClick={() => chooseCandidate(group, letter)} style={btn}>Use {letter}:</button>
              ))}
              {hasChanged && <button type="button" disabled={busy} onClick={() => loadAnyway(group)} style={btn}>Load anyway</button>}
              <button type="button" disabled={busy} onClick={() => skip(group)} style={btn}>Skip these</button>
            </div>
          </div>
        );
      })}

      <div style={{ display: "flex", justifyContent: "space-between", marginTop: 12 }}>
        <button type="button" onClick={cancel} style={ms.bs}>Cancel restore</button>
        <button type="button" disabled={busyKey !== null} onClick={finish} style={ms.bp}>Continue</button>
      </div>
    </Overlay>
  );
}
