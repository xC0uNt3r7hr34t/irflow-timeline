"use strict";

/**
 * volume-info.js — identify the volume a source file lives on.
 *
 * A drive letter is not an identity: a VHD or other mounted image comes back under a
 * different letter after a remount, and the same letter can later hold a different
 * volume. The volume serial number lives in the file system itself, so it survives a
 * letter change and is what a restored session is matched against. The drive "kind"
 * decides what to do when that identity cannot be found: a virtual or mounted image is
 * expected to come and go, while a fixed disk or a physical evidence drive is expected to
 * stay put and is never guessed at by path.
 *
 * Windows only. Other platforms return no volumes, so every file is treated as having no
 * drive identity and sessions fall back to the exact saved path.
 */

const fs = require("fs");
const { execFile } = require("child_process");

const KINDS = Object.freeze({
  VIRTUAL: "virtual",
  EXTERNAL: "external",
  FIXED: "fixed",
  NETWORK: "network",
  UNKNOWN: "unknown",
});

// Win32_Volume.DriveType
const DRIVE_TYPE = { REMOVABLE: 2, FIXED: 3, NETWORK: 4, OPTICAL: 5, RAM: 6 };

const VIRTUAL_BUS_TYPES = new Set(["file backed virtual", "virtual"]);
const EXTERNAL_BUS_TYPES = new Set(["usb", "1394", "sd", "mmc"]);
const FIXED_BUS_TYPES = new Set(["sata", "ata", "atapi", "sas", "nvme", "raid", "scsi", "sata express", "ssa", "fibre channel", "storage spaces", "spaces"]);
const NETWORK_BUS_TYPES = new Set(["iscsi"]);
// Third-party image mounters present themselves as ordinary disks with a telling model.
// "msft" alone is deliberately not here: Storage Spaces reports it for real fixed disks.
const VIRTUAL_MODEL_PATTERN = /virtual|vhd|arsenal|osfmount|imdisk|ftk imager|vmware|qemu|dokan/i;

const QUERY_TIMEOUT_MS = 10_000;
const CACHE_TTL_MS = 15_000;

// Constant script: nothing from the session file or the user is ever interpolated into it.
const POWERSHELL_SCRIPT = [
  "$ErrorActionPreference = 'SilentlyContinue'",
  "$disks = @{}",
  "Get-Disk | ForEach-Object { $disks[[int]$_.Number] = $_ }",
  "$parts = @{}",
  "Get-Partition | Where-Object { $_.DriveLetter } | ForEach-Object { $parts[[string]$_.DriveLetter] = [int]$_.DiskNumber }",
  "Get-CimInstance Win32_Volume | Where-Object { $_.DriveLetter } | ForEach-Object {",
  "  $l = $_.DriveLetter.Substring(0,1)",
  "  $d = $null",
  "  if ($parts.ContainsKey($l)) { $d = $disks[$parts[$l]] }",
  "  [pscustomobject]@{",
  "    letter = $l; serial = $_.SerialNumber; label = $_.Label; fileSystem = $_.FileSystem;",
  "    sizeBytes = [int64]$_.Capacity; driveType = [int]$_.DriveType;",
  "    busType = $(if ($d) { [string]$d.BusType } else { '' });",
  "    model = $(if ($d) { [string]$d.FriendlyName } else { '' })",
  "  }",
  "} | ConvertTo-Json -Compress",
].join("\n");

/** Volume serial as the familiar unsigned eight-digit hex, or null when unknown. */
function formatSerial(raw) {
  if (raw === null || raw === undefined || raw === "") return null;
  const n = Number(raw);
  if (!Number.isFinite(n)) return null;
  return (n >>> 0).toString(16).toUpperCase().padStart(8, "0");
}

function classifyVolume({ driveType, busType = "", model = "" } = {}) {
  const bus = String(busType || "").trim().toLowerCase();
  if (driveType === DRIVE_TYPE.NETWORK) return KINDS.NETWORK;
  if (driveType === DRIVE_TYPE.RAM) return KINDS.VIRTUAL;
  if (VIRTUAL_BUS_TYPES.has(bus) || VIRTUAL_MODEL_PATTERN.test(String(model || ""))) return KINDS.VIRTUAL;
  if (NETWORK_BUS_TYPES.has(bus)) return KINDS.NETWORK;
  if (driveType === DRIVE_TYPE.OPTICAL) return KINDS.EXTERNAL;
  if (EXTERNAL_BUS_TYPES.has(bus) || driveType === DRIVE_TYPE.REMOVABLE) return KINDS.EXTERNAL;
  if (FIXED_BUS_TYPES.has(bus)) return KINDS.FIXED;
  return KINDS.UNKNOWN;
}

function normalizeVolume(raw) {
  const letter = String(raw?.letter || "").trim().charAt(0).toUpperCase();
  if (!/^[A-Z]$/.test(letter)) return null;
  const driveType = Number.isFinite(Number(raw.driveType)) ? Number(raw.driveType) : null;
  const busType = String(raw.busType || "");
  const model = String(raw.model || "");
  return {
    letter,
    serial: formatSerial(raw.serial),
    label: String(raw.label || ""),
    fileSystem: String(raw.fileSystem || ""),
    sizeBytes: Number.isFinite(Number(raw.sizeBytes)) ? Number(raw.sizeBytes) : null,
    busType,
    model,
    kind: classifyVolume({ driveType, busType, model }),
  };
}

function parseVolumeJson(stdout) {
  const text = String(stdout || "").trim();
  if (!text) return [];
  const parsed = JSON.parse(text);
  const list = Array.isArray(parsed) ? parsed : [parsed];
  return list.map(normalizeVolume).filter(Boolean).sort((a, b) => a.letter.localeCompare(b.letter));
}

function runPowerShell(script, { timeoutMs = QUERY_TIMEOUT_MS, execFileImpl = execFile } = {}) {
  return new Promise((resolve, reject) => {
    execFileImpl(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", script],
      { timeout: timeoutMs, windowsHide: true, maxBuffer: 4 * 1024 * 1024 },
      (err, stdout) => (err ? reject(err) : resolve(stdout)),
    );
  });
}

let cache = { at: 0, volumes: null };
let inflight = null;

function invalidateVolumeCache() {
  cache = { at: 0, volumes: null };
}

/**
 * Mounted volumes with identity and kind. Never throws: a failed query (PowerShell
 * blocked, storage module missing, timeout) yields an empty list, which callers treat as
 * "identity unknown" rather than guessing.
 */
async function listVolumes({
  platform = process.platform,
  runner = runPowerShell,
  now = () => Date.now(),
  refresh = false,
} = {}) {
  if (platform !== "win32") return [];
  if (!refresh && cache.volumes && now() - cache.at < CACHE_TTL_MS) return cache.volumes;
  if (!refresh && inflight) return inflight;

  inflight = (async () => {
    try {
      const volumes = parseVolumeJson(await runner(POWERSHELL_SCRIPT));
      cache = { at: now(), volumes };
      return volumes;
    } catch {
      return cache.volumes || [];
    } finally {
      inflight = null;
    }
  })();
  return inflight;
}

/** `E:\Case\x.xlsx` -> { drive: "E", relPath: "Case\\x.xlsx" }; anything else -> null. */
function splitDrivePath(filePath) {
  const m = /^([A-Za-z]):[\\/](.*)$/.exec(String(filePath || ""));
  if (!m) return null;
  return { drive: m[1].toUpperCase(), relPath: m[2].replace(/\//g, "\\") };
}

/**
 * What to remember about a file at import time. Captured then, not at save time, because
 * one letter can hold different volumes at different moments of a long run.
 */
async function describeSource(filePath, { volumesProvider = listVolumes, statSync = fs.statSync } = {}) {
  let sourceSize = null;
  let sourceMtimeMs = null;
  try {
    const st = statSync(filePath);
    sourceSize = st.size;
    sourceMtimeMs = Math.round(st.mtimeMs);
  } catch { /* an unreadable file is reported by the import itself */ }

  const split = splitDrivePath(filePath);
  let volume = null;
  if (split) {
    try {
      const found = (await volumesProvider()).find((v) => v.letter === split.drive);
      if (found) {
        volume = {
          serial: found.serial,
          label: found.label,
          fileSystem: found.fileSystem,
          sizeBytes: found.sizeBytes,
          kind: found.kind,
          busType: found.busType,
          model: found.model,
        };
      }
    } catch { /* identity is best effort */ }
  }

  return {
    version: 1,
    drive: split?.drive || null,
    relPath: split?.relPath || null,
    volume,
    sourceSize,
    sourceMtimeMs,
  };
}

module.exports = {
  KINDS,
  classifyVolume,
  formatSerial,
  parseVolumeJson,
  listVolumes,
  invalidateVolumeCache,
  splitDrivePath,
  describeSource,
  POWERSHELL_SCRIPT,
};
