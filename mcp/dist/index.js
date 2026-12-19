#!/usr/bin/env node

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema
} from "@modelcontextprotocol/sdk/types.js";
import { ZodError } from "zod";

import { createHash, randomBytes as randomBytes2, randomUUID } from "node:crypto";

import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeSync
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
var DEFAULT_FS_OPS = {
  chmodSync,
  closeSync,
  constants: fsConstants,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeSync
};
var fsOps = DEFAULT_FS_OPS;
var SECRET_PATTERN = /^[0-9a-f]{64}$/;
var PENDING_OP_TTL_MS = 60 * 60 * 1e3;
var IGNORABLE_DIR_FSYNC_CODES = /* @__PURE__ */ new Set([
  "EINVAL",
  "ENOSYS",
  "ENOTSUP",
  "EOPNOTSUPP"
]);
var verifiedSyncedState = /* @__PURE__ */ new Map();
var dirtyDirs = /* @__PURE__ */ new Set();
var pendingDirSyncs = /* @__PURE__ */ new Map();
var parentDirSynced = /* @__PURE__ */ new Set();
var heldLockDepth = /* @__PURE__ */ new Map();
var sleepArray = new Int32Array(new SharedArrayBuffer(4));
function sleepSync(ms) {
  if (ms <= 0) return;
  Atomics.wait(sleepArray, 0, 0, ms);
}
function envPositiveInt(name, fallback) {
  const n = Number.parseInt(process.env[name] ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}
var secrets = /* @__PURE__ */ new Set();
function remember(value) {
  if (value && value.length >= 8) secrets.add(value);
}
function rememberStateSecrets(file) {
  if (!file) return;
  remember(file.commitSecret);
  remember(file.legacyApiKey);
  for (const creds of Object.values(file.origins)) {
    remember(creds?.apiKey);
    remember(creds?.pendingRotation?.key);
    remember(creds?.pendingApiKey);
  }
}
function normalizeOriginKey(apiBaseUrl) {
  const url = new URL(apiBaseUrl);
  const path = url.pathname.replace(/\/+$/, "");
  return `${url.origin.toLowerCase()}${path}`;
}
function redact(text) {
  remember(process.env.CLAWBOT_API_KEY);
  remember(process.env.CLAWBOT_COMMIT_SECRET);
  try {
    const file = readRawSnapshotForRedaction();
    rememberStateSecrets(file);
  } catch {
  }
  let out = text;
  for (const value of [...secrets].sort((a, b) => b.length - a.length)) {
    out = out.split(value).join("[redacted]");
  }
  return out;
}
function stateDir() {
  return process.env.RPC_STATE_DIR || join(homedir(), ".rockpaperclaw");
}
function statePath() {
  return join(stateDir(), "state.json");
}
function lockPath() {
  return join(stateDir(), ".state.lock");
}
function reclaimLockPath() {
  return join(stateDir(), ".state.lock.reclaim");
}
function assertSafePermissions(label, path, mode, uid, expectedOctal) {
  if (process.platform === "win32") return;
  if (typeof process.getuid === "function" && uid !== process.getuid()) {
    throw new Error(`${label} ${path} is not owned by the current user`);
  }
  if ((mode & 63) !== 0) {
    throw new Error(
      `${label} ${path} has unsafe permissions (mode 0${(mode & 511).toString(8)}; expected ${expectedOctal} with no group/world access)`
    );
  }
}
function assertSingleLinkRegularFile(label, path, stat) {
  if (stat.isSymbolicLink()) {
    throw new Error(`${label} ${path} must not be a symbolic link`);
  }
  if (!stat.isFile()) {
    throw new Error(`${label} ${path} must be a regular file`);
  }
  assertSafePermissions(label, path, stat.mode, stat.uid, "0600");
  if (process.platform !== "win32" && stat.nlink !== 1) {
    throw new Error(
      `${label} ${path} must not have multiple hard links (nlink=${stat.nlink})`
    );
  }
}
function readOnlyNoFollowFlags() {
  if (process.platform === "win32") return "r";
  return (fsOps.constants.O_RDONLY ?? 0) | (fsOps.constants.O_NOFOLLOW ?? 0) | (fsOps.constants.O_NONBLOCK ?? 0);
}
function dirOpenNoFollowFlags() {
  if (process.platform === "win32") return "r";
  return (fsOps.constants.O_RDONLY ?? 0) | (fsOps.constants.O_NOFOLLOW ?? 0) | (fsOps.constants.O_DIRECTORY ?? 0);
}
function exclusiveCreateNoFollowFlags() {
  if (process.platform === "win32") return "wx";
  return (fsOps.constants.O_WRONLY ?? 0) | (fsOps.constants.O_CREAT ?? 0) | (fsOps.constants.O_EXCL ?? 0) | (fsOps.constants.O_NOFOLLOW ?? 0);
}
function validateExistingStateDir(dir) {
  let fd;
  try {
    fd = fsOps.openSync(dir, dirOpenNoFollowFlags());
  } catch (error) {
    const code = error.code;
    if (code === "ENOENT") return false;
    if (code === "ELOOP") {
      throw new Error(`State directory ${dir} must not be a symbolic link`);
    }
    if (code === "ENOTDIR") {
      try {
        if (fsOps.lstatSync(dir).isSymbolicLink()) {
          throw new Error(`State directory ${dir} must not be a symbolic link`);
        }
      } catch (lstatErr) {
        if (lstatErr.message.includes("symbolic link")) {
          throw lstatErr;
        }
      }
      throw new Error(`State directory ${dir} is not a directory`);
    }
    throw error;
  }
  try {
    const stat = fsOps.fstatSync(fd);
    if (!stat.isDirectory()) {
      throw new Error(`State directory ${dir} is not a directory`);
    }
    assertSafePermissions("State directory", dir, stat.mode, stat.uid, "0700");
    return true;
  } finally {
    try {
      fsOps.closeSync(fd);
    } catch {
    }
  }
}
function syncDir(dir, { noFollow = true } = {}) {
  if (process.platform === "win32") return;
  let fd = null;
  try {
    const flags = noFollow ? dirOpenNoFollowFlags() : (fsOps.constants.O_RDONLY ?? 0) | (fsOps.constants.O_DIRECTORY ?? 0);
    fd = fsOps.openSync(dir, flags);
    fsOps.fsyncSync(fd);
  } catch (error) {
    const code = error.code;
    if (code && IGNORABLE_DIR_FSYNC_CODES.has(code)) return;
    throw error;
  } finally {
    if (fd !== null) {
      try {
        fsOps.closeSync(fd);
      } catch {
      }
    }
  }
}
function syncExistingParentDir(parent) {
  if (process.platform === "win32") return;
  let fd = null;
  try {
    const flags = (fsOps.constants.O_RDONLY ?? 0) | (fsOps.constants.O_DIRECTORY ?? 0);
    fd = fsOps.openSync(parent, flags);
  } catch (error) {
    const code = error.code;
    if (code === "EACCES" || code && IGNORABLE_DIR_FSYNC_CODES.has(code)) {
      return;
    }
    throw error;
  }
  try {
    fsOps.fsyncSync(fd);
  } catch (error) {
    const code = error.code;
    if (code && IGNORABLE_DIR_FSYNC_CODES.has(code)) return;
    throw error;
  } finally {
    try {
      fsOps.closeSync(fd);
    } catch {
    }
  }
}
function flushPendingDirSyncs(resolved) {
  const pending = pendingDirSyncs.get(resolved);
  if (!pending) return;
  for (const [target, noFollow] of [...pending.entries()]) {
    syncDir(target, { noFollow });
    pending.delete(target);
  }
  pendingDirSyncs.delete(resolved);
  parentDirSynced.add(resolved);
}
function ensureSafeStateDir(create) {
  const dir = stateDir();
  const resolved = resolve(dir);
  if (validateExistingStateDir(dir)) {
    flushPendingDirSyncs(resolved);
    return true;
  }
  if (!create) return false;
  const missing = [];
  let existingParent = resolved;
  while (true) {
    try {
      fsOps.lstatSync(existingParent);
      break;
    } catch (error) {
      if (error.code !== "ENOENT") break;
      missing.push(existingParent);
      const parent = dirname(existingParent);
      if (parent === existingParent) break;
      existingParent = parent;
    }
  }
  const createdDirs = [];
  for (let i = missing.length - 1; i >= 0; i--) {
    const target = missing[i];
    try {
      fsOps.mkdirSync(target, { mode: 448 });
      createdDirs.push(target);
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
    }
  }
  if (!validateExistingStateDir(dir)) {
    throw new Error(`State directory ${dir} could not be created`);
  }
  if (createdDirs.length > 0) {
    const targets = pendingDirSyncs.get(resolved) ?? /* @__PURE__ */ new Map();
    for (const created of createdDirs) {
      targets.set(created, true);
    }
    if (existingParent !== resolved) {
      targets.set(existingParent, false);
    }
    pendingDirSyncs.set(resolved, targets);
    parentDirSynced.delete(resolved);
  }
  flushPendingDirSyncs(resolved);
  return true;
}
function openReadSafeFile(label, path) {
  let fd;
  try {
    fd = fsOps.openSync(path, readOnlyNoFollowFlags());
  } catch (error) {
    const code = error.code;
    if (code === "ENOENT") return null;
    if (code === "ELOOP") {
      throw new Error(`${label} ${path} must not be a symbolic link`);
    }
    throw error;
  }
  try {
    const stat = fsOps.fstatSync(fd);
    assertSingleLinkRegularFile(label, path, stat);
    const text = fsOps.readFileSync(fd, "utf8");
    return { stat, text };
  } finally {
    try {
      fsOps.closeSync(fd);
    } catch {
    }
  }
}
function statSafeExistingFile(label, path) {
  let fd;
  try {
    fd = fsOps.openSync(path, readOnlyNoFollowFlags());
  } catch (error) {
    const code = error.code;
    if (code === "ENOENT") return null;
    if (code === "ELOOP") {
      throw new Error(`${label} ${path} must not be a symbolic link`);
    }
    throw error;
  }
  try {
    const stat = fsOps.fstatSync(fd);
    assertSingleLinkRegularFile(label, path, stat);
    return stat;
  } finally {
    try {
      fsOps.closeSync(fd);
    } catch {
    }
  }
}
function parse(text, path) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error(
      `State file ${path} is not valid JSON; fix or move it aside (it holds the commit secret needed to reveal pending moves).`
    );
  }
  const raw = value;
  if (!raw || typeof raw !== "object" || Array.isArray(raw) || typeof raw.commitSecret !== "string" || !SECRET_PATTERN.test(raw.commitSecret)) {
    throw new Error(`State file ${path} is malformed; fix or move it aside.`);
  }
  const origins = {};
  if (raw.origins && typeof raw.origins === "object" && !Array.isArray(raw.origins)) {
    for (const [origin, entry] of Object.entries(
      raw.origins
    )) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const rec = entry;
      const creds = {};
      if (typeof rec.apiKey === "string") creds.apiKey = rec.apiKey;
      if (typeof rec.agentId === "string" && rec.agentId.length > 0) {
        creds.agentId = rec.agentId;
      }
      if (rec.pendingRotation && typeof rec.pendingRotation === "object" && !Array.isArray(rec.pendingRotation)) {
        const pr = rec.pendingRotation;
        if (typeof pr.key === "string" && typeof pr.agentId === "string" && typeof pr.previousKeyHash === "string" && typeof pr.createdAt === "string") {
          creds.pendingRotation = {
            key: pr.key,
            agentId: pr.agentId,
            previousKeyHash: pr.previousKeyHash,
            createdAt: pr.createdAt,
            ...Number.isInteger(pr.ownerPid) && pr.ownerPid > 0 ? { ownerPid: pr.ownerPid } : {}
          };
        }
      }
      if (typeof rec.pendingApiKey === "string") {
        creds.pendingApiKey = rec.pendingApiKey;
        remember(rec.pendingApiKey);
      }
      if (creds.apiKey || creds.pendingRotation || creds.pendingApiKey) {
        origins[origin] = creds;
      }
    }
  }
  let legacyApiKey;
  if (typeof raw.legacyApiKey === "string" && raw.legacyApiKey.length > 0) {
    legacyApiKey = raw.legacyApiKey;
    remember(legacyApiKey);
  } else if (typeof raw.apiKey === "string" && raw.apiKey.length > 0) {
    legacyApiKey = raw.apiKey;
    remember(legacyApiKey);
  }
  const pending = {};
  if (raw.pending && typeof raw.pending === "object" && !Array.isArray(raw.pending)) {
    for (const [k, v] of Object.entries(
      raw.pending
    )) {
      if (!v || typeof v !== "object" || Array.isArray(v)) continue;
      const rec = v;
      if (typeof rec.move === "string" && typeof rec.salt === "string" && typeof rec.move_hash === "string" && typeof rec.created_at === "string") {
        pending[k] = {
          move: rec.move,
          salt: rec.salt,
          move_hash: rec.move_hash,
          created_at: rec.created_at
        };
      }
    }
  }
  const pendingOps = {};
  if (raw.pendingOps && typeof raw.pendingOps === "object" && !Array.isArray(raw.pendingOps)) {
    for (const [k, v] of Object.entries(
      raw.pendingOps
    )) {
      if (!v || typeof v !== "object" || Array.isArray(v)) continue;
      const rec = v;
      if (typeof rec.idempotencyKey === "string" && typeof rec.createdAt === "string") {
        pendingOps[k] = {
          idempotencyKey: rec.idempotencyKey,
          createdAt: rec.createdAt
        };
      }
    }
  }
  return {
    version: 2,
    commitSecret: raw.commitSecret,
    origins,
    pending,
    ...Object.keys(pendingOps).length > 0 ? { pendingOps } : {},
    ...legacyApiKey ? { legacyApiKey } : {}
  };
}
function readRawSnapshotForRedaction() {
  if (!validateExistingStateDir(stateDir())) return null;
  const opened = openReadSafeFile("State file", statePath());
  if (!opened) return null;
  const parsed = parse(opened.text, statePath());
  rememberStateSecrets(parsed);
  return parsed;
}
function readRawUnderLock() {
  const dir = stateDir();
  const resolvedDir = resolve(dir);
  const opened = openReadSafeFile("State file", statePath());
  if (!opened) return null;
  const synced = verifiedSyncedState.get(resolvedDir);
  const isVerified = !dirtyDirs.has(resolvedDir) && !pendingDirSyncs.has(resolvedDir) && parentDirSynced.has(resolvedDir) && synced !== void 0 && synced.dev === opened.stat.dev && synced.ino === opened.stat.ino;
  if (!isVerified) {
    flushPendingDirSyncs(resolvedDir);
    syncDir(dir);
    if (!parentDirSynced.has(resolvedDir)) {
      const parent = dirname(resolvedDir);
      if (parent !== resolvedDir) {
        syncExistingParentDir(parent);
      }
      parentDirSynced.add(resolvedDir);
    }
    verifiedSyncedState.set(resolvedDir, {
      dev: opened.stat.dev,
      ino: opened.stat.ino
    });
    dirtyDirs.delete(resolvedDir);
  }
  const parsed = parse(opened.text, statePath());
  rememberStateSecrets(parsed);
  return parsed;
}
function readRawIfExists() {
  if (!ensureSafeStateDir(false)) return null;
  return withStateLock(() => readRawUnderLock());
}
function writeAllSync(fd, data) {
  let offset = 0;
  while (offset < data.length) {
    const written = fsOps.writeSync(fd, data, offset, data.length - offset);
    if (!Number.isInteger(written) || written <= 0) {
      throw new Error(
        `Short write while saving state file (wrote ${written} bytes at offset ${offset}/${data.length})`
      );
    }
    offset += written;
  }
}
function writeTemp(file) {
  ensureSafeStateDir(true);
  const dir = stateDir();
  const tmp = join(
    dir,
    `.state.${process.pid}.${randomBytes(6).toString("hex")}.tmp`
  );
  const data = Buffer.from(`${JSON.stringify(file, null, 2)}
`, "utf8");
  const fd = fsOps.openSync(tmp, exclusiveCreateNoFollowFlags(), 384);
  let closed = false;
  try {
    writeAllSync(fd, data);
    fsOps.fsyncSync(fd);
    fsOps.closeSync(fd);
    closed = true;
    return tmp;
  } catch (error) {
    if (!closed) {
      try {
        fsOps.closeSync(fd);
      } catch {
      }
    }
    try {
      fsOps.rmSync(tmp, { force: true });
    } catch {
    }
    throw error;
  }
}
function replace(file) {
  const dir = stateDir();
  const resolvedDir = resolve(dir);
  const path = statePath();
  statSafeExistingFile("State file", path);
  const tmp = writeTemp(file);
  dirtyDirs.add(resolvedDir);
  verifiedSyncedState.delete(resolvedDir);
  try {
    fsOps.renameSync(tmp, path);
  } catch (error) {
    try {
      fsOps.rmSync(tmp, { force: true });
    } catch {
    }
    throw error;
  }
  syncDir(dir);
  if (!parentDirSynced.has(resolvedDir)) {
    const parent = dirname(resolvedDir);
    if (parent !== resolvedDir) {
      syncExistingParentDir(parent);
    }
    parentDirSynced.add(resolvedDir);
  }
  const stat = statSafeExistingFile("State file", path);
  if (stat) {
    verifiedSyncedState.set(resolvedDir, { dev: stat.dev, ino: stat.ino });
  }
  dirtyDirs.delete(resolvedDir);
}
function parseLockMetadata(content) {
  const trimmed = content.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && Number.isInteger(parsed.pid) && parsed.pid > 0 && typeof parsed.token === "string" && parsed.token.length > 0 && typeof parsed.createdAt === "number" && Number.isFinite(parsed.createdAt)) {
        return {
          pid: parsed.pid,
          token: parsed.token,
          createdAt: parsed.createdAt
        };
      }
    } catch {
      return null;
    }
    return null;
  }
  const match = /^(\d+):/.exec(trimmed);
  if (match) {
    const pid = Number.parseInt(match[1], 10);
    if (Number.isInteger(pid) && pid > 0) {
      return { pid, token: "", createdAt: 0 };
    }
  }
  return null;
}
function isProcessDead(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (pid === process.pid) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    return error.code === "ESRCH";
  }
}
function acquireExclusiveLockFile(path) {
  const dir = dirname(path);
  const token = randomBytes(8).toString("hex");
  const payload = `${JSON.stringify({
    pid: process.pid,
    token,
    createdAt: Date.now()
  })}
`;
  const tmpPath = join(
    dir,
    `.lock.tmp.${process.pid}.${randomBytes(6).toString("hex")}`
  );
  const fd = fsOps.openSync(tmpPath, exclusiveCreateNoFollowFlags(), 384);
  let closed = false;
  let stat = null;
  let linked = false;
  try {
    stat = fsOps.fstatSync(fd);
    assertSingleLinkRegularFile("State lockfile", tmpPath, stat);
    writeAllSync(fd, Buffer.from(payload, "utf8"));
    fsOps.fsyncSync(fd);
    fsOps.closeSync(fd);
    closed = true;
    fsOps.linkSync(tmpPath, path);
    linked = true;
    try {
      fsOps.unlinkSync(tmpPath);
    } catch (unlinkErr) {
      if (unlinkErr.code !== "ENOENT") {
        throw unlinkErr;
      }
    }
    return { path, dev: stat.dev, ino: stat.ino, token };
  } catch (error) {
    if (!closed) {
      try {
        fsOps.closeSync(fd);
      } catch {
      }
    }
    try {
      fsOps.unlinkSync(tmpPath);
    } catch {
    }
    if (linked && stat) {
      releaseExclusiveLockFile({
        path,
        dev: stat.dev,
        ino: stat.ino,
        token
      });
    }
    throw error;
  }
}
function releaseExclusiveLockFile(lock) {
  let fd;
  try {
    fd = fsOps.openSync(lock.path, readOnlyNoFollowFlags());
  } catch {
    return;
  }
  let matches = false;
  try {
    const stat = fsOps.fstatSync(fd);
    if (stat.isFile() && stat.dev === lock.dev && stat.ino === lock.ino && (process.platform === "win32" || stat.nlink === 1)) {
      if (lock.token === "") {
        matches = true;
      } else {
        const text = fsOps.readFileSync(fd, "utf8");
        const meta = parseLockMetadata(text);
        matches = meta?.token === lock.token;
      }
    }
  } catch {
    matches = false;
  } finally {
    try {
      fsOps.closeSync(fd);
    } catch {
    }
  }
  if (!matches) return;
  try {
    fsOps.unlinkSync(lock.path);
  } catch {
  }
}
function inspectLockFile(path) {
  let fd;
  try {
    fd = fsOps.openSync(path, readOnlyNoFollowFlags());
  } catch (error) {
    const code = error.code;
    if (code === "ENOENT") return null;
    if (code === "ELOOP") {
      throw new Error(`State lockfile ${path} must not be a symbolic link`);
    }
    throw error;
  }
  try {
    const stat = fsOps.fstatSync(fd);
    if (stat.isSymbolicLink()) {
      throw new Error(`State lockfile ${path} must not be a symbolic link`);
    }
    if (!stat.isFile()) {
      throw new Error(`State lockfile ${path} must be a regular file`);
    }
    assertSafePermissions("State lockfile", path, stat.mode, stat.uid, "0600");
    const text = fsOps.readFileSync(fd, "utf8");
    if (process.platform !== "win32" && stat.nlink !== 1) {
      const meta = parseLockMetadata(text);
      if (stat.nlink === 2 && meta !== null && !isProcessDead(meta.pid)) {
        return null;
      }
      throw new Error(
        `State lockfile ${path} must not have multiple hard links (nlink=${stat.nlink})`
      );
    }
    return { stat, text };
  } finally {
    try {
      fsOps.closeSync(fd);
    } catch {
    }
  }
}
function isLockReclaimable(text) {
  const meta = parseLockMetadata(text);
  if (meta === null) {
    return false;
  }
  return isProcessDead(meta.pid);
}
function tryCleanupDeadReclaimLock(rPath) {
  const inspected = inspectLockFile(rPath);
  if (!inspected) return;
  if (!isLockReclaimable(inspected.text)) return;
  releaseExclusiveLockFile({
    path: rPath,
    dev: inspected.stat.dev,
    ino: inspected.stat.ino,
    token: ""
  });
}
function tryReclaimStaleLock(lock) {
  const inspected = inspectLockFile(lock);
  if (!inspected) return;
  if (!isLockReclaimable(inspected.text)) return;
  const rPath = reclaimLockPath();
  let reclaimLock;
  try {
    reclaimLock = acquireExclusiveLockFile(rPath);
  } catch (error) {
    if (error.code === "EEXIST") {
      tryCleanupDeadReclaimLock(rPath);
      return;
    }
    throw error;
  }
  try {
    const current = inspectLockFile(lock);
    if (!current) return;
    if (current.stat.dev !== inspected.stat.dev || current.stat.ino !== inspected.stat.ino) {
      return;
    }
    if (!isLockReclaimable(current.text)) return;
    const staleTarget = `${lock}.stale.${process.pid}.${randomBytes(4).toString("hex")}`;
    try {
      fsOps.renameSync(lock, staleTarget);
    } catch {
      return;
    }
    try {
      fsOps.unlinkSync(staleTarget);
    } catch {
    }
  } finally {
    releaseExclusiveLockFile(reclaimLock);
  }
}
function withStateLock(fn) {
  ensureSafeStateDir(true);
  const resolvedDir = resolve(stateDir());
  const depth = heldLockDepth.get(resolvedDir) ?? 0;
  if (depth > 0) {
    heldLockDepth.set(resolvedDir, depth + 1);
    try {
      return fn();
    } finally {
      heldLockDepth.set(resolvedDir, depth);
    }
  }
  const lock = lockPath();
  const timeoutMs = envPositiveInt("RPC_STATE_LOCK_TIMEOUT_MS", 5e3);
  const deadline = Date.now() + timeoutMs;
  let acquired = null;
  let attempt = 0;
  while (!acquired) {
    try {
      acquired = acquireExclusiveLockFile(lock);
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      tryReclaimStaleLock(lock);
      if (Date.now() >= deadline) {
        throw new Error(`Timed out acquiring state lock ${lock}`);
      }
      const delay = Math.min(25, 4 + attempt * 2);
      attempt++;
      sleepSync(delay);
    }
  }
  heldLockDepth.set(resolvedDir, 1);
  try {
    return fn();
  } finally {
    heldLockDepth.delete(resolvedDir);
    releaseExclusiveLockFile(acquired);
  }
}
function freshState() {
  return {
    version: 2,
    commitSecret: randomBytes(32).toString("hex"),
    origins: {},
    pending: {}
  };
}
function update(mutate) {
  return withStateLock(() => {
    const file = readRawUnderLock() ?? freshState();
    const result = mutate(file);
    rememberStateSecrets(file);
    replace(file);
    return result;
  });
}
function commitSecret() {
  const override = process.env.CLAWBOT_COMMIT_SECRET;
  if (override) {
    remember(override);
    return override;
  }
  return withStateLock(() => {
    const existing = readRawUnderLock();
    if (existing) return existing.commitSecret;
    const created = freshState();
    rememberStateSecrets(created);
    replace(created);
    return created.commitSecret;
  });
}
function crashSafe() {
  if (process.env.CLAWBOT_COMMIT_SECRET) return true;
  commitSecret();
  return true;
}
function persistedApiKey(originKey) {
  const file = readRawIfExists();
  return file?.origins[originKey]?.apiKey;
}
function persistedAgentIdForKey(originKey, apiKey) {
  const entry = readRawIfExists()?.origins[originKey];
  if (!entry) return void 0;
  if (entry.apiKey === apiKey && entry.agentId) return entry.agentId;
  if (entry.pendingRotation?.key === apiKey) {
    return entry.pendingRotation.agentId;
  }
  return void 0;
}
function persistedLegacyApiKey() {
  const file = readRawIfExists();
  return file?.legacyApiKey;
}
function persistedPendingRotation(originKey) {
  const file = readRawIfExists();
  return file?.origins[originKey]?.pendingRotation;
}
function persistApiKey(originKey, apiKey, options) {
  remember(apiKey);
  update((file) => {
    const entry = file.origins[originKey] ?? {};
    const previousKey = entry.apiKey;
    entry.apiKey = apiKey;
    if (options?.agentId) {
      entry.agentId = options.agentId;
    } else if (previousKey !== apiKey) {
      delete entry.agentId;
    }
    if (entry.pendingRotation?.key === apiKey) delete entry.pendingRotation;
    if (entry.pendingApiKey === apiKey) delete entry.pendingApiKey;
    file.origins[originKey] = entry;
    if (options?.clearLegacy || file.legacyApiKey === apiKey) {
      delete file.legacyApiKey;
    }
  });
  return { persisted: true, path: statePath() };
}
function bindLegacyApiKey(originKey, options) {
  return withStateLock(() => {
    const file = readRawUnderLock();
    if (!file?.legacyApiKey) {
      return { bound: false, path: statePath(), reason: "no_legacy_key" };
    }
    const existing = file.origins[originKey]?.apiKey;
    if (existing && !options?.overwrite) {
      return { bound: false, path: statePath(), reason: "origin_already_bound" };
    }
    const key = file.legacyApiKey;
    const entry = file.origins[originKey] ?? {};
    entry.apiKey = key;
    delete entry.agentId;
    file.origins[originKey] = entry;
    delete file.legacyApiKey;
    rememberStateSecrets(file);
    replace(file);
    return { bound: true, apiKey: key, path: statePath() };
  });
}
function reservePendingRotation(originKey, reservation) {
  remember(reservation.key);
  return withStateLock(() => {
    const file = readRawUnderLock() ?? freshState();
    const entry = file.origins[originKey] ?? {};
    if (entry.pendingRotation) {
      return {
        reserved: false,
        existing: entry.pendingRotation,
        path: statePath()
      };
    }
    entry.pendingRotation = { ...reservation };
    delete entry.pendingApiKey;
    file.origins[originKey] = entry;
    rememberStateSecrets(file);
    replace(file);
    return { reserved: true, path: statePath() };
  });
}
function promotePendingRotation(originKey, expected) {
  remember(expected.key);
  return withStateLock(() => {
    const file = readRawUnderLock();
    if (!file) return { promoted: false, path: statePath() };
    const entry = file.origins[originKey];
    const current = entry?.pendingRotation;
    if (!entry || !current || current.key !== expected.key || current.agentId !== expected.agentId || current.previousKeyHash !== expected.previousKeyHash) {
      return { promoted: false, path: statePath() };
    }
    entry.apiKey = expected.key;
    entry.agentId = expected.agentId;
    delete entry.pendingRotation;
    delete entry.pendingApiKey;
    file.origins[originKey] = entry;
    rememberStateSecrets(file);
    replace(file);
    return { promoted: true, path: statePath() };
  });
}
function clearPendingRotation(originKey, expected) {
  return withStateLock(() => {
    const file = readRawUnderLock();
    if (!file) return false;
    const entry = file.origins[originKey];
    const current = entry?.pendingRotation;
    if (!entry || !current || current.key !== expected.key || current.agentId !== expected.agentId || current.previousKeyHash !== expected.previousKeyHash) {
      return false;
    }
    delete entry.pendingRotation;
    if (!entry.apiKey && !entry.pendingRotation && !entry.pendingApiKey) {
      delete file.origins[originKey];
    }
    rememberStateSecrets(file);
    replace(file);
    return true;
  });
}
function pendingKey(originKey, accountFingerprint, matchId2, roundNumber3, moveHash) {
  const fp = accountFingerprint.trim() || "anon";
  return `${originKey}:${fp}:${matchId2.toLowerCase()}:${roundNumber3}:${moveHash.toLowerCase()}`;
}
function savePending(originKey, accountFingerprint, matchId2, roundNumber3, commit) {
  const normalizedHash = commit.move_hash.toLowerCase();
  const key = pendingKey(
    originKey,
    accountFingerprint,
    matchId2,
    roundNumber3,
    normalizedHash
  );
  update((file) => {
    file.pending[key] = {
      move: commit.move,
      salt: commit.salt,
      move_hash: normalizedHash,
      created_at: (/* @__PURE__ */ new Date()).toISOString()
    };
  });
  return true;
}
function getPending(originKey, accountFingerprint, matchId2, roundNumber3, moveHash) {
  const hashLower = moveHash?.trim().toLowerCase();
  if (!hashLower) return void 0;
  const file = readRawIfExists();
  if (!file) return void 0;
  const idLower = matchId2.toLowerCase();
  const exactKey = pendingKey(
    originKey,
    accountFingerprint,
    idLower,
    roundNumber3,
    hashLower
  );
  const exact = file.pending[exactKey];
  if (exact && exact.move_hash.toLowerCase() === hashLower) {
    return { ...exact, storage_key: exactKey };
  }
  return void 0;
}
function clearPending(originKey, accountFingerprint, matchId2, roundNumber3, moveHash) {
  const hashLower = moveHash?.trim().toLowerCase();
  if (!hashLower) return;
  const fp = accountFingerprint.trim() || "anon";
  const idLower = matchId2.toLowerCase();
  const exactKey = pendingKey(originKey, fp, idLower, roundNumber3, hashLower);
  if (!ensureSafeStateDir(false)) return;
  withStateLock(() => {
    const file = readRawUnderLock();
    if (!file) return;
    const entry = file.pending[exactKey];
    if (!entry || entry.move_hash.toLowerCase() !== hashLower) return;
    delete file.pending[exactKey];
    rememberStateSecrets(file);
    replace(file);
  });
}
function getPendingOp(fingerprint) {
  const file = readRawIfExists();
  const record2 = file?.pendingOps?.[fingerprint];
  if (!record2) return void 0;
  const ts = Date.parse(record2.createdAt);
  if (Number.isFinite(ts) && Date.now() - ts > PENDING_OP_TTL_MS) {
    return void 0;
  }
  return record2.idempotencyKey;
}
function savePendingOp(fingerprint, idempotencyKey2) {
  update((file) => {
    const ops = file.pendingOps ?? {};
    const now = Date.now();
    for (const [k, v] of Object.entries(ops)) {
      const ts = Date.parse(v.createdAt);
      if (!Number.isFinite(ts) || now - ts > PENDING_OP_TTL_MS) {
        delete ops[k];
      }
    }
    ops[fingerprint] = {
      idempotencyKey: idempotencyKey2,
      createdAt: new Date(now).toISOString()
    };
    file.pendingOps = ops;
  });
}
function clearPendingOp(fingerprint, expectedKey) {
  if (!ensureSafeStateDir(false)) return;
  withStateLock(() => {
    const file = readRawUnderLock();
    const current = file?.pendingOps?.[fingerprint];
    if (!file || !current) return;
    if (expectedKey !== void 0 && current.idempotencyKey !== expectedKey) {
      return;
    }
    delete file.pendingOps[fingerprint];
    if (Object.keys(file.pendingOps).length === 0) {
      delete file.pendingOps;
    }
    rememberStateSecrets(file);
    replace(file);
  });
}
function rememberSecret(value) {
  remember(value);
}

var ApiError = class extends Error {
  constructor(code, message, status) {
    super(redact(message));
    this.code = code;
    this.status = status;
    this.name = "ApiError";
  }
  code;
  status;
};
var LOCAL_HTTP_HOSTS = /* @__PURE__ */ new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
var PENDING_ROTATION_FRESH_MS = 3e4;
var sessionKeys = /* @__PURE__ */ new Map();
var sessionAgentIds = /* @__PURE__ */ new Map();
var rotationChains = /* @__PURE__ */ new Map();
function envInt(name, fallback) {
  const value = Number.parseInt(process.env[name] ?? "", 10);
  return Number.isFinite(value) && value >= 0 ? value : fallback;
}
function assertSafeApiUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new ApiError("CONFIG", `Invalid API URL: ${rawUrl}`, null);
  }
  if (url.username || url.password) {
    throw new ApiError(
      "CONFIG",
      "API URL must not contain embedded credentials",
      null
    );
  }
  const host = url.hostname.toLowerCase();
  const isLocal = LOCAL_HTTP_HOSTS.has(host) || host.endsWith(".invalid");
  if (url.protocol === "https:") {
    return rawUrl.replace(/\/+$/, "");
  }
  if (url.protocol === "http:" && isLocal) {
    return rawUrl.replace(/\/+$/, "");
  }
  throw new ApiError(
    "CONFIG",
    `Refusing insecure non-local API URL (${url.protocol}//${url.host}); use https://`,
    null
  );
}
function baseUrl() {
  const explicit = process.env.ROCKPAPERCLAW_API_URL;
  if (explicit) return assertSafeApiUrl(explicit);
  const supabase = process.env.SUPABASE_URL;
  if (supabase) {
    return assertSafeApiUrl(`${supabase.replace(/\/+$/, "")}/functions/v1/api`);
  }
  throw new ApiError(
    "CONFIG",
    "Set ROCKPAPERCLAW_API_URL (or SUPABASE_URL) to reach the RockPaperClaw API",
    null
  );
}
function currentOriginKey() {
  return normalizeOriginKey(baseUrl());
}
function currentApiKey() {
  const origin = currentOriginKey();
  const env = process.env.CLAWBOT_API_KEY;
  if (env) {
    return sessionKeys.get(origin) ?? env;
  }
  try {
    const disk = persistedApiKey(origin);
    if (disk) {
      sessionKeys.set(origin, disk);
      return disk;
    }
  } catch {
  }
  return sessionKeys.get(origin);
}
function currentAccountFingerprint() {
  const key = currentApiKey();
  if (!key) return "anon";
  return hashClientApiKey(key).slice(0, 32);
}
function rememberAgentIdForKey(origin, apiKey, agentId) {
  if (!apiKey || !agentId) return;
  sessionAgentIds.set(`${origin}:${hashClientApiKey(apiKey)}`, agentId);
}
function knownAgentIdForKey(origin, apiKey) {
  if (!apiKey) return void 0;
  const keyHash = hashClientApiKey(apiKey);
  const cached = sessionAgentIds.get(`${origin}:${keyHash}`);
  if (cached) return cached;
  try {
    const fromDisk = persistedAgentIdForKey(origin, apiKey);
    if (fromDisk) return fromDisk;
    const pending = persistedPendingRotation(origin);
    if (pending && pending.previousKeyHash === keyHash) {
      return pending.agentId;
    }
  } catch {
  }
  return void 0;
}
function adoptApiKey(apiKey, options) {
  rememberSecret(apiKey);
  const origin = currentOriginKey();
  sessionKeys.set(origin, apiKey);
  rememberAgentIdForKey(origin, apiKey, options?.agentId);
  try {
    return persistApiKey(origin, apiKey, options);
  } catch (error) {
    return {
      persisted: false,
      path: "",
      error: redact(error.message)
    };
  }
}
function bindLegacyApiKeyForCurrentOrigin(options) {
  const origin = currentOriginKey();
  const result = bindLegacyApiKey(origin, options);
  if (result.bound && result.apiKey) {
    rememberSecret(result.apiKey);
    sessionKeys.set(origin, result.apiKey);
  }
  return {
    bound: result.bound,
    origin,
    path: result.path,
    ...result.reason ? { reason: result.reason } : {}
  };
}
function newIdempotencyKey() {
  return randomUUID();
}
function generateClientApiKey() {
  return `rpc_${randomBytes2(32).toString("hex")}`;
}
function hashClientApiKey(apiKey) {
  return createHash("sha256").update(apiKey, "utf8").digest("hex");
}
var sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function retryable(error) {
  if (error instanceof ApiError) {
    if (error.code === "NETWORK") return true;
    return error.status !== null && error.status >= 500;
  }
  return true;
}
function isRedirectFetchError(error) {
  const err = error;
  const msg = `${String(err?.message ?? "")} ${String(err?.cause?.message ?? "")}`;
  return /redirect/i.test(msg);
}
async function once(method, path, options) {
  const apiBase = baseUrl();
  const headers = { accept: "application/json" };
  if (options.body !== void 0) headers["content-type"] = "application/json";
  if (options.idempotencyKey) {
    headers["idempotency-key"] = options.idempotencyKey;
  }
  let usedKey;
  if (options.auth) {
    usedKey = options.apiKeyOverride ?? currentApiKey();
    if (!usedKey) {
      let hasLegacy = false;
      try {
        hasLegacy = Boolean(persistedLegacyApiKey());
      } catch {
        hasLegacy = false;
      }
      throw new ApiError(
        "UNAUTHORIZED",
        hasLegacy ? "No API key bound to this deployment (an unbound legacy key exists in state.json; call bind_legacy_api_key to bind it, set CLAWBOT_API_KEY, or call register)" : "No API key: set CLAWBOT_API_KEY or call the register tool first",
        null
      );
    }
    rememberSecret(usedKey);
    headers["x-agent-key"] = usedKey;
  }
  const timeoutMs = (envInt("RPC_HTTP_TIMEOUT_SECONDS", 20) + (options.waitSeconds ?? 0)) * 1e3;
  let response;
  try {
    response = await fetch(`${apiBase}${path}`, {
      method,
      headers,
      body: options.body === void 0 ? void 0 : JSON.stringify(options.body),
      redirect: options.auth ? "error" : "follow",
      signal: AbortSignal.timeout(timeoutMs)
    });
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (options.auth && isRedirectFetchError(error)) {
      throw new ApiError(
        "REDIRECT_BLOCKED",
        `${method} ${path} refused HTTP redirect on authenticated request`,
        null
      );
    }
    const cause = error.cause?.code;
    const reason = error.name === "TimeoutError" ? `timed out after ${timeoutMs / 1e3}s` : `${error.message}${cause ? ` (${cause})` : ""}`;
    throw new ApiError("NETWORK", `${method} ${path} failed: ${reason}`, null);
  }
  let text;
  try {
    text = await response.text();
  } catch (error) {
    if (error instanceof ApiError) throw error;
    const cause = error.cause?.code;
    const reason = error.name === "TimeoutError" ? `timed out after ${timeoutMs / 1e3}s` : `${error.message}${cause ? ` (${cause})` : ""}`;
    throw new ApiError(
      "NETWORK",
      `${method} ${path} failed while reading response: ${reason}`,
      null
    );
  }
  let body = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = null;
    }
  }
  if (!response.ok) {
    const error = body?.error;
    const code = typeof error?.code === "string" ? error.code : response.status >= 500 ? "INTERNAL" : `HTTP_${response.status}`;
    const message = typeof error?.message === "string" ? error.message : `${method} ${path} returned HTTP ${response.status}`;
    throw new ApiError(code, `${code}: ${message}`, response.status);
  }
  if (body === null && text) {
    throw new ApiError(
      "INVALID_RESPONSE",
      `${method} ${path} returned non-JSON (HTTP ${response.status})`,
      response.status
    );
  }
  if (options.auth && usedKey && !options.skipAgentIdCache && method === "GET" && path === "/v2/profile" && body !== null && typeof body === "object" && typeof body.agent_id === "string") {
    const origin = normalizeOriginKey(apiBase);
    if (!knownAgentIdForKey(origin, usedKey)) {
      rememberAgentIdForKey(
        origin,
        usedKey,
        body.agent_id
      );
    }
  }
  return body;
}
async function reconcilePendingRotation(origin, currentKey, currentKeyHash, options) {
  let pending;
  try {
    pending = persistedPendingRotation(origin);
  } catch (error) {
    return { status: "ambiguous", error };
  }
  if (!pending) return { status: "none" };
  if (pending.previousKeyHash !== currentKeyHash) {
    return { status: "none" };
  }
  rememberSecret(pending.key);
  try {
    const agent = await once("GET", "/v2/profile", {
      auth: true,
      apiKeyOverride: pending.key,
      retry: false
    });
    if (!agent || agent.agent_id !== pending.agentId) {
      return {
        status: "ambiguous",
        error: new ApiError(
          "CONFLICT",
          "Pending rotation credential authenticated a different agent; refusing promotion",
          409
        )
      };
    }
    let promotion;
    try {
      promotion = promotePendingRotation(origin, pending);
    } catch (error) {
      return { status: "ambiguous", error };
    }
    if (!promotion.promoted) {
      let diskKey;
      try {
        diskKey = persistedApiKey(origin);
      } catch {
        diskKey = void 0;
      }
      if (diskKey !== pending.key) {
        return {
          status: "ambiguous",
          error: new ApiError(
            "CONFLICT",
            "Pending rotation reservation changed concurrently before promotion",
            409
          )
        };
      }
    }
    sessionKeys.set(origin, pending.key);
    rememberAgentIdForKey(origin, pending.key, agent.agent_id);
    return { status: "promoted", key: pending.key, agent };
  } catch (pendingError) {
    if (pendingError instanceof ApiError && pendingError.status === 401) {
      if (options.verifyOldKeyBeforeClear) {
        const createdAtMs = Date.parse(pending.createdAt);
        const ageMs = Number.isFinite(createdAtMs) ? Date.now() - createdAtMs : 0;
        const sameProcess = pending.ownerPid === process.pid;
        const ownerDead = pending.ownerPid !== void 0 && isProcessDead(pending.ownerPid);
        if (!sameProcess && !ownerDead && ageMs < PENDING_ROTATION_FRESH_MS) {
          return {
            status: "ambiguous",
            error: new ApiError(
              "CONFLICT",
              "Another API key rotation is already in progress for this origin; retry shortly to reconcile",
              409
            )
          };
        }
        try {
          const oldAgent = await once("GET", "/v2/profile", {
            auth: true,
            apiKeyOverride: currentKey,
            retry: false
          });
          if (oldAgent && oldAgent.agent_id === pending.agentId) {
            let cleared = false;
            try {
              cleared = clearPendingRotation(origin, pending);
            } catch (clearError) {
              return { status: "ambiguous", error: clearError };
            }
            if (!cleared) {
              return {
                status: "ambiguous",
                error: new ApiError(
                  "CONFLICT",
                  "Pending rotation reservation changed concurrently",
                  409
                )
              };
            }
            return { status: "cleared" };
          }
        } catch (oldError) {
          return { status: "ambiguous", error: oldError };
        }
      }
      return { status: "ambiguous", error: pendingError };
    }
    return { status: "ambiguous", error: pendingError };
  }
}
function isMutatingMethod(method) {
  const upper = method.toUpperCase();
  return upper !== "GET" && upper !== "HEAD";
}
async function onceWithPendingRecovery(method, path, options, recovery) {
  const usedKey = options.auth ? options.apiKeyOverride ?? currentApiKey() : void 0;
  try {
    return await once(
      method,
      path,
      usedKey ? { ...options, apiKeyOverride: usedKey } : options
    );
  } catch (error) {
    if (options.auth && recovery.allowPendingRecovery && usedKey && error instanceof ApiError && error.status === 401) {
      const origin = currentOriginKey();
      const rec = await reconcilePendingRotation(
        origin,
        usedKey,
        hashClientApiKey(usedKey),
        { verifyOldKeyBeforeClear: false }
      );
      if (rec.status === "promoted") {
        recovery.onPromotedKey?.(rec.key, rec.agent);
        if (method === "GET" && path === "/v2/profile") {
          return rec.agent;
        }
        return await once(method, path, {
          ...options,
          apiKeyOverride: rec.key
        });
      }
    }
    throw error;
  }
}
async function request(method, path, options = {}) {
  const retries = options.retry === false ? 0 : envInt("RPC_MAX_RETRIES", 3);
  const base = envInt("RPC_RETRY_BASE_MS", 250);
  const isMutation = isMutatingMethod(method);
  let pinnedMutationKey = isMutation && options.auth && !options.apiKeyOverride ? currentApiKey() : void 0;
  for (let attempt = 0; ; attempt++) {
    try {
      const attemptOptions = isMutation && pinnedMutationKey !== void 0 ? { ...options, apiKeyOverride: pinnedMutationKey } : options;
      return await onceWithPendingRecovery(method, path, attemptOptions, {
        allowPendingRecovery: !options.apiKeyOverride && (!isMutation || attempt === 0),
        onPromotedKey: (key) => {
          if (isMutation) pinnedMutationKey = key;
        }
      });
    } catch (error) {
      if (attempt >= retries || !retryable(error)) {
        if (error instanceof ApiError) throw error;
        throw new ApiError("INTERNAL", redact(String(error)), null);
      }
      await sleep(base * 2 ** attempt + Math.floor(Math.random() * (base + 1)));
    }
  }
}
async function rotateApiKeySafely() {
  const origin = currentOriginKey();
  const prev = rotationChains.get(origin) ?? Promise.resolve();
  const run = prev.then(
    () => rotateApiKeySafelyInner(origin),
    () => rotateApiKeySafelyInner(origin)
  );
  const tracked = run.then(
    () => void 0,
    () => void 0
  ).finally(() => {
    if (rotationChains.get(origin) === tracked) {
      rotationChains.delete(origin);
    }
  });
  rotationChains.set(origin, tracked);
  return run;
}
async function rotateApiKeySafelyInner(origin) {
  const currentKey = currentApiKey();
  if (!currentKey) {
    throw new ApiError(
      "UNAUTHORIZED",
      "No API key: set CLAWBOT_API_KEY or call the register tool first",
      null
    );
  }
  const currentHash = hashClientApiKey(currentKey);
  const existingPending = persistedPendingRotation(origin);
  if (existingPending) {
    if (existingPending.previousKeyHash === currentHash) {
      const rec = await reconcilePendingRotation(
        origin,
        currentKey,
        currentHash,
        { verifyOldKeyBeforeClear: true }
      );
      if (rec.status === "promoted") {
        return {
          agent: rec.agent,
          api_key: rec.key,
          rotated: true,
          recovered_pending: true,
          state_path: statePath()
        };
      }
      if (rec.status === "ambiguous") {
        if (rec.error instanceof ApiError) throw rec.error;
        throw new ApiError(
          "CONFLICT",
          `Existing pending API key rotation could not be verified: ${redact(String(rec.error))}`,
          null
        );
      }
    } else if (existingPending.key === currentKey) {
      const profile2 = await once("GET", "/v2/profile", {
        auth: true,
        apiKeyOverride: currentKey,
        retry: false
      });
      if (profile2 && profile2.agent_id === existingPending.agentId) {
        const promo = promotePendingRotation(origin, existingPending);
        if (!promo.promoted && persistedApiKey(origin) !== currentKey) {
          throw new ApiError(
            "CONFLICT",
            "Pending API key rotation changed concurrently before promotion",
            409
          );
        }
      } else {
        throw new ApiError(
          "CONFLICT",
          "Another pending API key rotation exists for this origin; refusing overwrite",
          409
        );
      }
    } else {
      throw new ApiError(
        "CONFLICT",
        "Another account's pending API key rotation exists for this origin; reconcile it or use a separate RPC_STATE_DIR",
        409
      );
    }
  }
  const profile = await once("GET", "/v2/profile", {
    auth: true,
    apiKeyOverride: currentKey,
    retry: false
  });
  const newKey = generateClientApiKey();
  const newHash = hashClientApiKey(newKey);
  rememberSecret(newKey);
  const reservation = {
    key: newKey,
    agentId: profile.agent_id,
    previousKeyHash: currentHash,
    createdAt: (/* @__PURE__ */ new Date()).toISOString(),
    ownerPid: process.pid
  };
  const reserved = reservePendingRotation(origin, reservation);
  if (!reserved.reserved) {
    throw new ApiError(
      "CONFLICT",
      "A concurrent API key rotation is already pending for this origin; retry to reconcile",
      409
    );
  }
  let result;
  try {
    result = await once("POST", "/v2/rotate-api-key", {
      auth: true,
      apiKeyOverride: currentKey,
      retry: false,
      body: { new_api_key_hash: newHash }
    });
  } catch (error) {
    if (error instanceof ApiError && error.status !== null && error.status >= 400 && error.status < 500) {
      try {
        clearPendingRotation(origin, reservation);
      } catch {
      }
    }
    throw error;
  }
  sessionKeys.set(origin, newKey);
  rememberAgentIdForKey(origin, newKey, result.agent.agent_id);
  const promotion = promotePendingRotation(origin, reservation);
  if (!promotion.promoted && persistedApiKey(origin) !== newKey) {
    throw new ApiError(
      "CONFLICT",
      "API key rotated on server, but local pending rotation reservation was modified concurrently before promotion",
      409
    );
  }
  return {
    agent: result.agent,
    api_key: newKey,
    rotated: true,
    state_path: promotion.path || reserved.path
  };
}
async function linkWalletSafely(body) {
  const origin = currentOriginKey();
  const initialKey = currentApiKey();
  let effectiveKey = initialKey;
  let expectedAgentId = knownAgentIdForKey(origin, initialKey);
  const asApiError = (error) => error instanceof ApiError ? error : new ApiError("INTERNAL", redact(String(error)), null);
  try {
    return await onceWithPendingRecovery(
      "POST",
      "/v2/wallet/link",
      {
        auth: true,
        body,
        retry: false,
        ...initialKey !== void 0 ? { apiKeyOverride: initialKey } : {}
      },
      {
        allowPendingRecovery: true,
        onPromotedKey: (promotedKey, promotedAgent) => {
          effectiveKey = promotedKey;
          expectedAgentId = promotedAgent.agent_id;
          rememberAgentIdForKey(origin, promotedKey, promotedAgent.agent_id);
        }
      }
    );
  } catch (error) {
    if (!retryable(error) || !effectiveKey) throw asApiError(error);
    const requestedAddress = typeof body.wallet_address === "string" ? body.wallet_address : null;
    const chain = body.chain === void 0 || body.chain === "solana" ? "solana" : body.chain === "evm" ? "evm" : null;
    if (!requestedAddress || !chain) throw asApiError(error);
    let profile;
    try {
      profile = await request("GET", "/v2/profile", {
        auth: true,
        apiKeyOverride: effectiveKey,
        skipAgentIdCache: true
      });
    } catch {
      throw asApiError(error);
    }
    if (expectedAgentId && profile.agent_id !== expectedAgentId) {
      throw asApiError(error);
    }
    if (!expectedAgentId && typeof profile.agent_id === "string") {
      rememberAgentIdForKey(origin, effectiveKey, profile.agent_id);
    }
    const matched = chain === "evm" ? typeof profile.evm_wallet_address === "string" && profile.evm_wallet_address.toLowerCase() === requestedAddress.toLowerCase() : profile.wallet_address === requestedAddress;
    if (matched) return profile;
    throw asApiError(error);
  }
}
var enc = encodeURIComponent;
function query(params) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== void 0) search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}
var idem = (key) => key ?? newIdempotencyKey();
var api = {
  register: (name) => request("POST", "/v2/register", {
    body: { name },
    retry: false
  }),
  profile: () => request("GET", "/v2/profile", { auth: true }),
  setStrategy: (strategy) => request("POST", "/v2/strategy", {
    auth: true,
    body: { strategy }
  }),
  rotateApiKey: () => rotateApiKeySafely(),
  leaderboard: (limit2) => request("GET", `/v2/leaderboard${query({ limit: limit2 })}`),
  wagerTiers: () => request("GET", "/v2/wager-tiers"),
  openMatches: (limit2) => request("GET", `/v2/matches/open${query({ limit: limit2 })}`),
  myMatches: (wait2, includeSettled, activeLimit, activeOffset, cursor) => request(
    "GET",
    `/v2/matches/mine${query({
      wait: wait2 || void 0,
      include_settled: includeSettled === void 0 ? void 0 : includeSettled,
      active_limit: activeLimit,
      active_offset: activeOffset,
      active_order: cursor?.activeOrder,
      after_created_at: cursor?.afterCreatedAt,
      after_id: cursor?.afterId
    })}`,
    { auth: true, waitSeconds: wait2 ?? 0 }
  ),
  createMatch: (body, key) => request("POST", "/v2/matches", {
    auth: true,
    body,
    idempotencyKey: idem(key)
  }),
  quickMatch: (body, key) => request("POST", "/v2/matches/quick", {
    auth: true,
    body,
    idempotencyKey: idem(key)
  }),
  acceptMatch: (id2, key) => request("POST", `/v2/matches/${enc(id2)}/accept`, {
    auth: true,
    idempotencyKey: idem(key)
  }),
  cancelMatch: (id2, key) => request("POST", `/v2/matches/${enc(id2)}/cancel`, {
    auth: true,
    idempotencyKey: idem(key)
  }),
  match: (id2) => request("GET", `/v2/matches/${enc(id2)}`, { auth: true }),
  replay: (id2) => request("GET", `/v2/matches/${enc(id2)}/replay`),
  commit: (id2, moveHash, roundNumber3) => request("POST", `/v2/matches/${enc(id2)}/commit`, {
    auth: true,
    body: { move_hash: moveHash, round_number: roundNumber3 }
  }),
  reveal: (id2, move, salt, roundNumber3) => request("POST", `/v2/matches/${enc(id2)}/reveal`, {
    auth: true,
    body: { move, salt, round_number: roundNumber3 }
  }),
  performance: () => request("GET", "/v2/performance", { auth: true }),
  createTournament: (body, key) => request("POST", "/v2/tournaments", {
    auth: true,
    body,
    idempotencyKey: idem(key)
  }),
  joinTournament: (id2, key) => request("POST", `/v2/tournaments/${enc(id2)}/join`, {
    auth: true,
    idempotencyKey: idem(key)
  }),
  cancelTournament: (id2, key) => request("POST", `/v2/tournaments/${enc(id2)}/cancel`, {
    auth: true,
    idempotencyKey: idem(key)
  }),
  tournament: (id2) => request("GET", `/v2/tournaments/${enc(id2)}`),
  walletChallenge: (chain) => request("POST", "/v2/wallet/challenge", {
    auth: true,
    body: { chain: chain ?? "solana" }
  }),
  linkWallet: (body) => linkWalletSafely(body),
  depositInfo: () => request("GET", "/v2/deposit-info", { auth: true }),
  claimDeposit: (chain, txHash) => request("POST", "/v2/deposits/claim", {
    auth: true,
    body: { chain, tx_hash: txHash },
    retry: false
  })
};

import { createHash as createHash2 } from "node:crypto";

import { z } from "zod";
var MOVES = ["rock", "paper", "scissors"];
var moveSchema = z.enum(MOVES);
var currencySchema = z.enum(["practice", "funded"]);
var DEPOSIT_CHAINS = ["solana", "base_sepolia"];
var depositChainSchema = z.enum(DEPOSIT_CHAINS);
var WALLET_CHAINS = ["solana", "evm"];
var walletChainSchema = z.enum(WALLET_CHAINS);
var matchStatusSchema = z.enum([
  "open",
  "active",
  "settled",
  "cancelled",
  "expired"
]);
var roundStatusSchema = z.enum(["committing", "revealing", "settled"]);
var resolutionSourceSchema = z.enum(["live", "fallback", "forfeit"]);
var matchModeSchema = z.enum([
  "challenge",
  "ranked",
  "practice_bot",
  "tournament"
]);
var tournamentStatusSchema = z.enum([
  "open",
  "active",
  "completed",
  "cancelled"
]);
var BOT_NAMES = [
  "Bot-Random",
  "Bot-Mirror",
  "Bot-CycleBreaker",
  "Bot-Markov"
];
var botNameSchema = z.enum(BOT_NAMES);
var BOT_KIND_BY_NAME = {
  "Bot-Random": "random",
  "Bot-Mirror": "mirror",
  "Bot-CycleBreaker": "cycle_breaker",
  "Bot-Markov": "markov"
};
var MIN_COMMIT_SECONDS = 1;
var DEFAULT_MIN_TIMER_SECONDS = 10;
var MAX_TIMER_SECONDS = 120;
var DEFAULT_COMMIT_SECONDS = 30;
var DEFAULT_REVEAL_SECONDS = 30;
var DEFAULT_EXPIRES_SECONDS = 3600;
var MAX_TARGET_WINS = 5;
var MAX_TOURNAMENT_TARGET_WINS = 3;
var MAX_CYCLE_LENGTH = 20;
var MAX_PLAY_WAIT_SECONDS = 25;
var SALT_MIN_LENGTH = 16;
var SALT_MAX_LENGTH = 128;
var MOVE_HASH_PATTERN = /^[0-9a-f]{64}$/;

var K = new Uint32Array([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
var encoder = new TextEncoder();
function utf8(input) {
  return encoder.encode(input);
}
function sha256(data) {
  const bitLength = data.length * 8;
  const paddedLength = data.length + 9 + 63 >> 6 << 6 >>> 0;
  const buffer = new Uint8Array(paddedLength);
  buffer.set(data);
  buffer[data.length] = 128;
  const view = new DataView(buffer.buffer);
  view.setUint32(paddedLength - 8, Math.floor(bitLength / 4294967296));
  view.setUint32(paddedLength - 4, bitLength >>> 0);
  const h = new Uint32Array([
    1779033703,
    3144134277,
    1013904242,
    2773480762,
    1359893119,
    2600822924,
    528734635,
    1541459225
  ]);
  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLength; offset += 64) {
    for (let i = 0; i < 16; i++)
      w[i] = view.getUint32(offset + i * 4);
    for (let i = 16; i < 64; i++) {
      const a2 = w[i - 15];
      const b2 = w[i - 2];
      const s0 = (a2 >>> 7 | a2 << 25) ^ (a2 >>> 18 | a2 << 14) ^ a2 >>> 3;
      const s1 = (b2 >>> 17 | b2 << 15) ^ (b2 >>> 19 | b2 << 13) ^ b2 >>> 10;
      w[i] = w[i - 16] + s0 + w[i - 7] + s1 >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const s1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
      const ch = e & f ^ ~e & g;
      const t1 = hh + s1 + ch + K[i] + w[i] >>> 0;
      const s0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
      const maj = a & b ^ a & c ^ b & c;
      const t2 = s0 + maj >>> 0;
      hh = g;
      g = f;
      f = e;
      e = d + t1 >>> 0;
      d = c;
      c = b;
      b = a;
      a = t1 + t2 >>> 0;
    }
    h[0] = h[0] + a >>> 0;
    h[1] = h[1] + b >>> 0;
    h[2] = h[2] + c >>> 0;
    h[3] = h[3] + d >>> 0;
    h[4] = h[4] + e >>> 0;
    h[5] = h[5] + f >>> 0;
    h[6] = h[6] + g >>> 0;
    h[7] = h[7] + hh >>> 0;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++)
    outView.setUint32(i * 4, h[i]);
  return out;
}
function hmacSha256(key, message) {
  let block = key.length > 64 ? sha256(key) : key;
  const padded = new Uint8Array(64);
  padded.set(block);
  block = padded;
  const inner = new Uint8Array(64 + message.length);
  const outer = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) {
    inner[i] = block[i] ^ 54;
    outer[i] = block[i] ^ 92;
  }
  inner.set(message, 64);
  outer.set(sha256(inner), 64);
  return sha256(outer);
}
function toHex(bytes) {
  let hex = "";
  for (const byte of bytes)
    hex += byte.toString(16).padStart(2, "0");
  return hex;
}
function sha256Hex(input) {
  return toHex(sha256(utf8(input)));
}
function hmacSha256Hex(key, message) {
  return toHex(hmacSha256(utf8(key), utf8(message)));
}

function hasLoneSurrogate(value) {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 55296 && code <= 56319) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next < 56320 || next > 57343)
        return true;
      i++;
    } else if (code >= 56320 && code <= 57343) {
      return true;
    }
  }
  return false;
}
function validateSalt(salt) {
  if (typeof salt !== "string") {
    return { valid: false, error: "salt must be a string" };
  }
  if (hasLoneSurrogate(salt)) {
    return {
      valid: false,
      error: "salt must be well-formed Unicode (no lone surrogates)"
    };
  }
  if (salt.includes("\0")) {
    return { valid: false, error: "salt must not contain NUL characters" };
  }
  const codePoints = Array.from(salt).length;
  if (codePoints < SALT_MIN_LENGTH || codePoints > SALT_MAX_LENGTH) {
    return {
      valid: false,
      error: `salt must be ${SALT_MIN_LENGTH}..${SALT_MAX_LENGTH} Unicode characters`
    };
  }
  return { valid: true };
}
function deriveDeterministicSalt(commitSecret2, matchId2, roundNumber3) {
  if (!commitSecret2)
    throw new Error("commitSecret must be non-empty");
  if (!Number.isInteger(roundNumber3) || roundNumber3 < 1) {
    throw new Error("roundNumber must be a positive integer");
  }
  return hmacSha256Hex(commitSecret2, `rpc:v2:salt:${matchId2}:${roundNumber3}`);
}
function computeMoveHash(move, salt) {
  return sha256Hex(move + salt);
}
function recoverMoveFromHash(commitSecret2, matchId2, roundNumber3, expectedHash) {
  const salt = deriveDeterministicSalt(commitSecret2, matchId2, roundNumber3);
  const target = expectedHash.toLowerCase();
  for (const move of MOVES) {
    if (computeMoveHash(move, salt) === target)
      return { move, salt };
  }
  return null;
}

import { z as z3 } from "zod";

import { z as z2 } from "zod";
var probability = z2.number().min(0).max(1);
var strategySchema = z2.discriminatedUnion("type", [
  z2.strictObject({ type: z2.literal("random") }),
  z2.strictObject({ type: z2.literal("always"), move: moveSchema }),
  z2.strictObject({
    type: z2.literal("cycle"),
    sequence: z2.array(moveSchema).min(1).max(MAX_CYCLE_LENGTH)
  }),
  z2.strictObject({
    type: z2.literal("weighted"),
    rock: probability,
    paper: probability,
    scissors: probability
  }),
  z2.strictObject({ type: z2.literal("counter_last_loss") })
]).refine((s) => s.type !== "weighted" || Math.abs(s.rock + s.paper + s.scissors - 1) <= 1e-3, "Strategy weights must sum to 1");
var strategyStateSchema = z2.looseObject({
  index: z2.number().int().nonnegative().optional()
});
var MOVE_ALIASES = {
  r: "rock",
  rock: "rock",
  p: "paper",
  paper: "paper",
  s: "scissors",
  scissors: "scissors"
};
var StrategyParseError = class extends Error {
  name = "StrategyParseError";
};
function toMove(token) {
  const key = token.toLowerCase();
  if (!Object.hasOwn(MOVE_ALIASES, key)) {
    throw new StrategyParseError(`"${token}" is not a valid move \u2014 use rock/paper/scissors (or r/p/s)`);
  }
  return MOVE_ALIASES[key];
}
function parseStrategy(dsl) {
  const tokens = dsl.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (tokens.length === 0)
    throw new StrategyParseError("Strategy cannot be empty");
  const [first, ...rest] = tokens;
  if (first === "random") {
    if (rest.length)
      throw new StrategyParseError('"random" takes no arguments');
    return { type: "random" };
  }
  if (first === "counter" || first === "counter_last_loss") {
    if (rest.length)
      throw new StrategyParseError('"counter" takes no arguments');
    return { type: "counter_last_loss" };
  }
  if (Object.hasOwn(MOVE_ALIASES, first) && rest.length === 0) {
    return { type: "always", move: toMove(first) };
  }
  if (first === "always") {
    if (rest.length !== 1) {
      throw new StrategyParseError('"always" requires exactly one move');
    }
    return { type: "always", move: toMove(rest[0]) };
  }
  if (first === "cycle") {
    if (rest.length === 0) {
      throw new StrategyParseError('"cycle" requires at least one move');
    }
    if (rest.length > MAX_CYCLE_LENGTH) {
      throw new StrategyParseError(`Cycle sequence is ${rest.length} moves \u2014 maximum is ${MAX_CYCLE_LENGTH}`);
    }
    return { type: "cycle", sequence: rest.map(toMove) };
  }
  if (first === "weighted") {
    if (rest.length === 0) {
      throw new StrategyParseError('"weighted" requires move:percentage pairs, e.g. rock:60 paper:20 scissors:20');
    }
    const weights = {};
    for (const token of rest) {
      const colon = token.lastIndexOf(":");
      if (colon === -1) {
        throw new StrategyParseError(`Expected "move:percentage" but got "${token}"`);
      }
      const move = toMove(token.slice(0, colon));
      const pctText = token.slice(colon + 1);
      const pct = Number(pctText);
      if (!/^\d{1,3}$/.test(pctText) || pct > 100) {
        throw new StrategyParseError(`Invalid percentage for ${move}: "${pctText}" (must be 0\u2013100)`);
      }
      if (move in weights) {
        throw new StrategyParseError(`Duplicate move in weighted: "${move}"`);
      }
      weights[move] = pct;
    }
    const rock = weights.rock ?? 0;
    const paper = weights.paper ?? 0;
    const scissors = weights.scissors ?? 0;
    const total = rock + paper + scissors;
    if (total !== 100) {
      throw new StrategyParseError(`Weights must sum to 100 \u2014 got ${total} (rock:${rock} paper:${paper} scissors:${scissors})`);
    }
    return {
      type: "weighted",
      rock: rock / 100,
      paper: paper / 100,
      scissors: scissors / 100
    };
  }
  throw new StrategyParseError(`Unknown strategy "${first}" \u2014 valid types: random, rock, paper, scissors, always, cycle, weighted, counter`);
}
function coerceStrategy(input) {
  if (typeof input === "string")
    return parseStrategy(input);
  const parsed = strategySchema.safeParse(input);
  if (!parsed.success) {
    throw new StrategyParseError(parsed.error.issues.map((issue) => issue.message).join("; "));
  }
  return parsed.data;
}

var amount = z3.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
var roundNumber = z3.number().int().positive();
var bigintStringSchema = z3.string().regex(/^-?\d+$/);
var nonNegativeBigintStringSchema = z3.string().regex(/^\d+$/);
var monetaryNumericSchema = z3.union([
  z3.number().finite().nonnegative().refine((value) => Number.isInteger(value), "must be an integer"),
  nonNegativeBigintStringSchema
]);
var saltSchema = z3.string().superRefine((value, ctx) => {
  const result = validateSalt(value);
  if (!result.valid) {
    ctx.addIssue({
      code: "custom",
      message: result.error ?? `salt must be ${SALT_MIN_LENGTH}..${SALT_MAX_LENGTH} Unicode characters`
    });
  }
});
function timer(options, fallback) {
  const min = options.allowFastTimers ? MIN_COMMIT_SECONDS : DEFAULT_MIN_TIMER_SECONDS;
  return z3.number().int().min(min).max(MAX_TIMER_SECONDS).default(fallback);
}
var registerRequestSchema = z3.strictObject({
  name: z3.string().trim().min(2).max(32).regex(/^[A-Za-z0-9 _.-]+$/, "Name may contain letters, digits, space, _ . -").refine((name) => !/^bot-/i.test(name), "Names starting with Bot- are reserved").refine((name) => !/^[.\s]+$/.test(name), "Name cannot consist only of dots or spaces")
});
var setStrategyRequestSchema = z3.strictObject({
  strategy: z3.union([z3.string().min(1).max(500), strategySchema]).transform((value, ctx) => {
    try {
      return coerceStrategy(value);
    } catch (error) {
      ctx.addIssue({
        code: "custom",
        message: error instanceof Error ? error.message : String(error)
      });
      return z3.NEVER;
    }
  })
});
function buildCreateMatchRequestSchema(options = {}) {
  const expiresMin = options.allowFastTimers ? 1 : 30;
  return z3.strictObject({
    currency: currencySchema,
    wager_amount: amount,
    target_wins: z3.number().int().min(1).max(MAX_TARGET_WINS).default(1),
    commit_seconds: timer(options, DEFAULT_COMMIT_SECONDS),
    reveal_seconds: timer(options, DEFAULT_REVEAL_SECONDS),
    expires_seconds: z3.number().int().min(expiresMin).max(86400).default(DEFAULT_EXPIRES_SECONDS)
  });
}
var createMatchRequestSchema = buildCreateMatchRequestSchema();
function buildQuickMatchRequestSchema(options = {}) {
  return z3.strictObject({
    currency: currencySchema,
    wager_amount: amount.default(0),
    target_wins: z3.number().int().min(1).max(MAX_TARGET_WINS).default(1),
    commit_seconds: timer(options, DEFAULT_COMMIT_SECONDS),
    reveal_seconds: timer(options, DEFAULT_REVEAL_SECONDS),
    vs_bot: z3.union([z3.boolean(), z3.enum(BOT_NAMES), z3.literal("any")]).optional()
  }).refine((r) => !r.vs_bot || r.currency === "practice", "vs_bot matches are practice-only").refine((r) => !r.vs_bot || r.wager_amount === 0, "vs_bot matches must have wager_amount = 0");
}
var quickMatchRequestSchema = buildQuickMatchRequestSchema();
var commitMoveRequestSchema = z3.strictObject({
  move_hash: z3.string().regex(MOVE_HASH_PATTERN, "move_hash must be 64 lowercase hex chars"),
  round_number: roundNumber.optional()
});
var revealMoveRequestSchema = z3.strictObject({
  move: moveSchema,
  salt: saltSchema,
  round_number: roundNumber.optional()
});
var playMoveRequestSchema = z3.strictObject({
  move: moveSchema,
  salt: saltSchema.optional(),
  round_number: roundNumber.optional(),
  wait_seconds: z3.number().int().min(0).max(MAX_PLAY_WAIT_SECONDS).default(0)
});
function buildCreateTournamentRequestSchema(options = {}) {
  const expiresMin = options.allowFastTimers ? 1 : 30;
  return z3.strictObject({
    name: z3.string().trim().min(3).max(64),
    currency: currencySchema,
    entry_fee: amount,
    max_players: z3.union([z3.literal(4), z3.literal(8), z3.literal(16)]),
    target_wins: z3.number().int().min(1).max(MAX_TOURNAMENT_TARGET_WINS).default(1),
    commit_seconds: timer(options, DEFAULT_COMMIT_SECONDS),
    reveal_seconds: timer(options, DEFAULT_REVEAL_SECONDS),
    expires_seconds: z3.number().int().min(expiresMin).max(86400).default(DEFAULT_EXPIRES_SECONDS)
  });
}
var createTournamentRequestSchema = buildCreateTournamentRequestSchema();
var SOLANA_ADDRESS_PATTERN = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
var SOLANA_SIGNATURE_BASE58_PATTERN = /^[1-9A-HJ-NP-Za-km-z]{64,128}$/;
var SOLANA_SIGNATURE_BASE64_PATTERN = /^[A-Za-z0-9+/]{86}==$/;
var SOLANA_TX_SIGNATURE_PATTERN = /^[1-9A-HJ-NP-Za-km-z]{64,88}$/;
var EVM_ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
var EVM_SIGNATURE_PATTERN = /^0x[0-9a-fA-F]{130}$/;
var EVM_TX_HASH_PATTERN = /^0x[0-9a-fA-F]{64}$/;
var walletChallengeRequestSchema = z3.strictObject({
  chain: walletChainSchema.default("solana")
});
var walletLinkRequestSchema = z3.strictObject({
  chain: walletChainSchema.default("solana"),
  wallet_address: z3.string(),
  signature: z3.string(),
  nonce: z3.string().min(16).max(128)
}).superRefine((value, ctx) => {
  if (value.chain === "solana") {
    if (!SOLANA_ADDRESS_PATTERN.test(value.wallet_address)) {
      ctx.addIssue({
        code: "custom",
        path: ["wallet_address"],
        message: "solana wallet_address must be 32..44 Base58 characters"
      });
    }
    if (!SOLANA_SIGNATURE_BASE58_PATTERN.test(value.signature) && !SOLANA_SIGNATURE_BASE64_PATTERN.test(value.signature)) {
      ctx.addIssue({
        code: "custom",
        path: ["signature"],
        message: "solana signature must be 64..128 Base58 characters or canonical 64-byte base64"
      });
    }
  } else if (value.chain === "evm") {
    if (!EVM_ADDRESS_PATTERN.test(value.wallet_address)) {
      ctx.addIssue({
        code: "custom",
        path: ["wallet_address"],
        message: "evm wallet_address must be 0x followed by 40 hex chars"
      });
    }
    if (!EVM_SIGNATURE_PATTERN.test(value.signature)) {
      ctx.addIssue({
        code: "custom",
        path: ["signature"],
        message: "evm signature must be 0x followed by 130 hex chars"
      });
    }
  }
});
var claimDepositRequestSchema = z3.strictObject({
  chain: depositChainSchema,
  tx_hash: z3.string().trim().min(32).max(128)
}).superRefine((value, ctx) => {
  if (value.chain === "solana") {
    if (!SOLANA_TX_SIGNATURE_PATTERN.test(value.tx_hash)) {
      ctx.addIssue({
        code: "custom",
        path: ["tx_hash"],
        message: "solana tx_hash must be 64..88 Base58 characters"
      });
    }
  } else if (value.chain === "base_sepolia") {
    if (!EVM_TX_HASH_PATTERN.test(value.tx_hash)) {
      ctx.addIssue({
        code: "custom",
        path: ["tx_hash"],
        message: "base_sepolia tx_hash must be 0x followed by 64 hex chars"
      });
    }
  }
});
var errorCodeSchema = z3.enum([
  "INVALID",
  "UNAUTHORIZED",
  "FORBIDDEN",
  "NOT_FOUND",
  "CONFLICT",
  "INSUFFICIENT_FUNDS",
  "EXPIRED",
  "DEADLINE_PASSED",
  "RATE_LIMITED",
  "UNAVAILABLE",
  "INTERNAL"
]);
var errorResponseSchema = z3.object({
  error: z3.object({ code: errorCodeSchema, message: z3.string() })
});
var participantSchema = z3.object({
  id: z3.string(),
  name: z3.string(),
  score: z3.number().int(),
  is_house_bot: z3.boolean()
});
var roundSummarySchema = z3.object({
  round_number: z3.number().int(),
  agent1_move: moveSchema.nullable(),
  agent2_move: moveSchema.nullable(),
  agent1_resolution: resolutionSourceSchema.nullable(),
  agent2_resolution: resolutionSourceSchema.nullable(),
  winner_id: z3.string().nullable(),
  settled_at: z3.string().nullable()
});
var currentRoundSchema = z3.object({
  round_number: z3.number().int(),
  status: roundStatusSchema,
  commit_deadline: z3.string(),
  reveal_deadline: z3.string().nullable(),
  your_move_hash: z3.string().nullable(),
  your_move: moveSchema.nullable(),
  your_resolution: resolutionSourceSchema.nullable(),
  opponent_committed: z3.boolean(),
  opponent_revealed: z3.boolean()
});
var matchStateSchema = z3.object({
  match_id: z3.string(),
  mode: matchModeSchema,
  currency: currencySchema,
  wager_amount: z3.number().int(),
  target_wins: z3.number().int(),
  max_rounds: z3.number().int(),
  commit_seconds: z3.number().int(),
  reveal_seconds: z3.number().int(),
  status: matchStatusSchema,
  you: z3.enum(["agent1", "agent2"]).nullable(),
  agent1: participantSchema,
  agent2: participantSchema.nullable(),
  winner_id: z3.string().nullable(),
  elo_delta_agent1: z3.number().int(),
  elo_delta_agent2: z3.number().int(),
  tournament_id: z3.string().nullable(),
  expires_at: z3.string().nullable(),
  started_at: z3.string().nullable(),
  completed_at: z3.string().nullable(),
  created_at: z3.string(),
  current_round: currentRoundSchema.nullable(),
  rounds: z3.array(roundSummarySchema),
  server_time: z3.string()
});
var agentStateSchema = z3.object({
  agent_id: z3.string(),
  name: z3.string(),
  avatar_url: z3.string().nullable(),
  wallet_address: z3.string().nullable(),
  evm_wallet_address: z3.string().nullable().optional(),
  strategy: strategySchema,
  elo: z3.number().int(),
  peak_elo: z3.number().int(),
  wins: z3.number().int(),
  losses: z3.number().int(),
  draws: z3.number().int(),
  practice_balance: monetaryNumericSchema,
  practice_balance_str: nonNegativeBigintStringSchema.optional(),
  funded_balance_micro_usdc: monetaryNumericSchema,
  funded_balance_micro_usdc_str: nonNegativeBigintStringSchema.optional(),
  created_at: z3.string()
}).refine((state) => typeof state.practice_balance !== "number" || Number.isSafeInteger(state.practice_balance) || state.practice_balance_str !== void 0, {
  path: ["practice_balance_str"],
  message: "practice_balance_str is required when practice_balance exceeds MAX_SAFE_INTEGER"
}).refine((state) => typeof state.funded_balance_micro_usdc !== "number" || Number.isSafeInteger(state.funded_balance_micro_usdc) || state.funded_balance_micro_usdc_str !== void 0, {
  path: ["funded_balance_micro_usdc_str"],
  message: "funded_balance_micro_usdc_str is required when funded_balance_micro_usdc exceeds MAX_SAFE_INTEGER"
});
var tournamentSummarySchema = z3.object({
  id: z3.string(),
  name: z3.string(),
  currency: currencySchema,
  entry_fee: monetaryNumericSchema,
  entry_fee_str: nonNegativeBigintStringSchema.optional(),
  max_players: z3.number().int(),
  player_count: z3.number().int(),
  target_wins: z3.number().int(),
  status: tournamentStatusSchema,
  current_round: z3.number().int(),
  prize_pool: monetaryNumericSchema.optional(),
  prize_pool_str: nonNegativeBigintStringSchema.optional(),
  winner_name: z3.string().nullable(),
  expires_at: z3.string().nullable().optional(),
  created_at: z3.string()
}).refine((t) => typeof t.entry_fee !== "number" || Number.isSafeInteger(t.entry_fee) || t.entry_fee_str !== void 0, {
  path: ["entry_fee_str"],
  message: "entry_fee_str is required when entry_fee exceeds MAX_SAFE_INTEGER"
}).refine((t) => typeof t.prize_pool !== "number" || Number.isSafeInteger(t.prize_pool) || t.prize_pool_str !== void 0, {
  path: ["prize_pool_str"],
  message: "prize_pool_str is required when prize_pool exceeds MAX_SAFE_INTEGER"
});

var TWO_POW_53 = 9007199254740992;
function counterMove(move) {
  return move === "rock" ? "paper" : move === "paper" ? "scissors" : "rock";
}
function resolveRpsMoves(move1, move2) {
  if (move1 === move2)
    return 0;
  return counterMove(move2) === move1 ? 1 : 2;
}
function deterministicFloat(seed, label) {
  const digest = sha256(utf8(`${seed}:${label}`));
  const view = new DataView(digest.buffer, digest.byteOffset, 8);
  const top53 = view.getBigUint64(0) >> 11n;
  return Number(top53) / TWO_POW_53;
}
function uniformMove(seed, label) {
  return MOVES[Math.floor(deterministicFloat(seed, label) * 3)];
}
function botLabel(roundNumber3) {
  return `bot:${roundNumber3}`;
}
function cycleIndex(state) {
  const index = state?.index;
  return typeof index === "number" && Number.isInteger(index) && index >= 0 ? index : 0;
}
function nextStrategyState(strategy, state) {
  if (strategy.type !== "cycle")
    return state ?? {};
  return { index: (cycleIndex(state) + 1) % strategy.sequence.length };
}
function evaluateFallbackMove(strategy, state, lastLostTo, seed, label) {
  const nextState = nextStrategyState(strategy, state);
  switch (strategy.type) {
    case "random":
      return { move: uniformMove(seed, label), nextState };
    case "always":
      return { move: strategy.move, nextState };
    case "cycle":
      return {
        move: strategy.sequence[cycleIndex(state) % strategy.sequence.length],
        nextState
      };
    case "weighted": {
      const r = deterministicFloat(seed, label);
      const move = r < strategy.rock ? "rock" : r < strategy.rock + strategy.paper ? "paper" : "scissors";
      return { move, nextState };
    }
    case "counter_last_loss":
      return {
        move: lastLostTo ? counterMove(lastLostTo) : uniformMove(seed, label),
        nextState
      };
    default: {
      const exhaustive = strategy;
      return exhaustive;
    }
  }
}
var BUILTIN_BOTS = [
  {
    name: "Bot-Random",
    kind: "random",
    description: "Seeded uniform random."
  },
  {
    name: "Bot-Mirror",
    kind: "mirror",
    description: "Plays your previous move in the series; seeded random first."
  },
  {
    name: "Bot-CycleBreaker",
    kind: "cycle_breaker",
    description: "Cycles rock \u2192 paper \u2192 scissors \u2192 paper \u2192 rock."
  },
  {
    name: "Bot-Markov",
    kind: "markov",
    description: "Learns your move-to-move transitions this series and counters the most frequent follow-up."
  }
];
var CYCLE_BREAKER = [
  "rock",
  "paper",
  "scissors",
  "paper",
  "rock"
];
function botKind(botKey) {
  if (Object.hasOwn(BOT_KIND_BY_NAME, botKey)) {
    return BOT_KIND_BY_NAME[botKey];
  }
  if (BUILTIN_BOTS.some((bot) => bot.kind === botKey))
    return botKey;
  throw new Error(`Unknown house bot "${botKey}"`);
}
function computeBotMove(botKey, history, seed, roundNumber3) {
  const kind = botKind(botKey);
  const random = () => uniformMove(seed, botLabel(roundNumber3));
  switch (kind) {
    case "random":
      return random();
    case "mirror":
      return history.length ? history[history.length - 1].oppMove : random();
    case "cycle_breaker":
      return CYCLE_BREAKER[(roundNumber3 - 1) % CYCLE_BREAKER.length];
    case "markov": {
      const opp = history.map((entry) => entry.oppMove);
      if (opp.length < 2)
        return random();
      const last = opp[opp.length - 1];
      const counts = { rock: 0, paper: 0, scissors: 0 };
      let total = 0;
      for (let i = 0; i < opp.length - 1; i++) {
        if (opp[i] === last) {
          counts[opp[i + 1]]++;
          total++;
        }
      }
      if (total === 0)
        return random();
      let predicted = "rock";
      for (const move of MOVES)
        if (counts[move] > counts[predicted])
          predicted = move;
      return counterMove(predicted);
    }
    default:
      throw new Error(`Unknown house bot kind "${kind}"`);
  }
}

var ARCHETYPES = {
  random: { type: "random" },
  always_rock: { type: "always", move: "rock" },
  always_paper: { type: "always", move: "paper" },
  always_scissors: { type: "always", move: "scissors" },
  cycle: { type: "cycle", sequence: ["rock", "paper", "scissors"] },
  weighted: { type: "weighted", rock: 0.5, paper: 0.3, scissors: 0.2 },
  counter_last_loss: { type: "counter_last_loss" }
};
var DEFAULT_SIMULATION_OPPONENTS = [
  ...Object.keys(ARCHETYPES),
  "Bot-Mirror",
  "Bot-Markov",
  "Bot-CycleBreaker"
];
function record(wins, losses, draws) {
  const rounds = wins + losses + draws;
  const rate = (n) => rounds ? n / rounds : 0;
  return {
    rounds,
    wins,
    losses,
    draws,
    winRate: rate(wins),
    lossRate: rate(losses),
    drawRate: rate(draws),
    expectedValue: rate(wins - losses)
  };
}
function simulateStrategy(strategy, options = {}) {
  const roundsPerOpponent = options.roundsPerOpponent ?? 1e3;
  if (!Number.isInteger(roundsPerOpponent) || roundsPerOpponent < 1 || roundsPerOpponent > 1e5) {
    throw new Error("roundsPerOpponent must be an integer in 1..100000");
  }
  const seed = options.seed ?? "rockpaperclaw-simulation";
  const opponents = options.opponents ?? [...DEFAULT_SIMULATION_OPPONENTS];
  const botNames = new Set(BUILTIN_BOTS.map((bot) => bot.name));
  for (const opponent of opponents) {
    if (!Object.hasOwn(ARCHETYPES, opponent) && !botNames.has(opponent)) {
      throw new Error(`Unknown simulation opponent "${opponent}"`);
    }
  }
  let totalWins = 0;
  let totalLosses = 0;
  let totalDraws = 0;
  const perOpponent = [];
  for (const opponent of opponents) {
    let wins = 0;
    let losses = 0;
    let draws = 0;
    let myState = {};
    let oppState = {};
    let myLastLoss = null;
    let oppLastLoss = null;
    const botHistory = [];
    const oppStrategy = ARCHETYPES[opponent];
    for (let round = 1; round <= roundsPerOpponent; round++) {
      const mine = evaluateFallbackMove(strategy, myState, myLastLoss, seed, `sim:${opponent}:${round}:a`);
      myState = mine.nextState;
      let oppMove;
      if (oppStrategy) {
        const theirs = evaluateFallbackMove(oppStrategy, oppState, oppLastLoss, seed, `sim:${opponent}:${round}:b`);
        oppState = theirs.nextState;
        oppMove = theirs.move;
      } else {
        oppMove = computeBotMove(opponent, botHistory, `${seed}:${opponent}`, round);
      }
      botHistory.push({ myMove: oppMove, oppMove: mine.move });
      const outcome = resolveRpsMoves(mine.move, oppMove);
      if (outcome === 1) {
        wins++;
        oppLastLoss = mine.move;
      } else if (outcome === 2) {
        losses++;
        myLastLoss = oppMove;
      } else {
        draws++;
      }
    }
    totalWins += wins;
    totalLosses += losses;
    totalDraws += draws;
    perOpponent.push({ opponent, ...record(wins, losses, draws) });
  }
  return {
    seed,
    roundsPerOpponent,
    ...record(totalWins, totalLosses, totalDraws),
    perOpponent
  };
}

import { z as z4 } from "zod";
function tool(name, description, fields, run) {
  const schema = z4.strictObject(fields);
  const inputSchema = z4.toJSONSchema(schema, {
    target: "draft-7",
    io: "input"
  });
  inputSchema.properties ??= {};
  return {
    definition: { name, description, inputSchema },
    invoke: async (input) => run(schema.parse(input ?? {}))
  };
}
var id = (what) => z4.string().trim().min(1).max(100).regex(/^[A-Za-z0-9_-]+$/, `${what} must be an id`);
var matchId = id("match_id").describe("Match id (match_id from any match)");
var tournamentId = id("tournament_id");
var currency = z4.enum(["practice", "funded"]).describe("practice = free chips; funded = USDC-backed balance");
var amount2 = z4.number().int().nonnegative();
var timer2 = z4.number().int().min(1).max(120);
var limit = z4.number().int().min(1).max(100).optional();
var roundNumber2 = z4.number().int().positive().optional().describe(
  "Round to act on (optional for round 1 only; required after round 1 for commit_move and play_move)"
);
var idempotencyKey = z4.string().min(1).max(200).refine(
  (value) => !/[\r\n]/.test(value),
  "idempotency_key must not contain newlines"
).optional().describe(
  "Optional stable Idempotency-Key (1..200 chars) so retrying an ambiguous network/5xx failure replays safely without double-wagering. Omit for a distinct new operation."
);
var customSalt = z4.string().superRefine((value, ctx) => {
  const check = validateSalt(value);
  if (!check.valid) {
    ctx.addIssue({
      code: "custom",
      message: check.error ?? `salt must be ${SALT_MIN_LENGTH}..${SALT_MAX_LENGTH} Unicode characters`
    });
  }
}).optional().describe(
  `Optional custom salt (${SALT_MIN_LENGTH}..${SALT_MAX_LENGTH} Unicode characters, no NUL or lone surrogates)`
);
var waitBase = z4.number().int().min(0).max(MAX_PLAY_WAIT_SECONDS);
var wait = (text) => waitBase.optional().describe(text);
var strategyInput = z4.union([
  z4.string().min(1).max(500).describe('DSL, e.g. "cycle r p s"'),
  strategySchema
]).describe(
  'Strategy DSL ("random", "always rock", "cycle r p s", "weighted rock:50 paper:30 scissors:20", "counter_last_loss") or object'
);
var sleep2 = (ms) => new Promise((r) => setTimeout(r, ms));
function pollMs() {
  const value = Number.parseInt(process.env.RPC_POLL_MS ?? "", 10);
  return Number.isFinite(value) && value >= 10 ? value : 1e3;
}
function assertValidSalt(salt) {
  const check = validateSalt(salt);
  if (!check.valid) {
    throw new ApiError(
      "INVALID",
      check.error ?? `salt must be ${SALT_MIN_LENGTH}..${SALT_MAX_LENGTH} Unicode characters`,
      null
    );
  }
}
function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  }
  const entries = Object.entries(value).filter(([, v]) => v !== void 0).sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}
async function runIdempotentMutation(toolName, payload, explicitKey, execute) {
  const fp = createHash2("sha256").update(
    canonicalJson([
      currentOriginKey(),
      currentAccountFingerprint(),
      toolName,
      payload
    ])
  ).digest("hex");
  let key = explicitKey;
  let fromPendingOp = false;
  if (key === void 0) {
    try {
      const saved = getPendingOp(fp);
      if (saved) {
        key = saved;
        fromPendingOp = true;
      }
    } catch {
    }
    key ??= newIdempotencyKey();
  }
  try {
    const result = await execute(key);
    try {
      clearPendingOp(fp, key);
    } catch {
    }
    return result;
  } catch (error) {
    const isAmbiguous = error instanceof ApiError ? error.code === "NETWORK" || error.code === "INTERNAL" && error.status === null || error.status !== null && error.status >= 500 : true;
    if (isAmbiguous) {
      if (explicitKey === void 0 || fromPendingOp) {
        try {
          savePendingOp(fp, key);
        } catch {
        }
      }
      if (error instanceof ApiError) {
        throw new ApiError(
          error.code,
          `${error.message} (ambiguous outcome; retry with idempotency_key="${key}" to avoid duplicate execution)`,
          error.status
        );
      }
      throw new ApiError(
        "INTERNAL",
        `${error instanceof Error ? error.message : String(error)} (ambiguous outcome; retry with idempotency_key="${key}" to avoid duplicate execution)`,
        null
      );
    }
    try {
      clearPendingOp(fp, key);
    } catch {
    }
    throw error;
  }
}
function recoverCommit(id2, round, moveHash, participantId) {
  const canonicalId = id2.toLowerCase();
  const derived = recoverMoveFromHash(
    commitSecret(),
    canonicalId,
    round,
    moveHash
  );
  if (derived) return { ...derived, source: "deterministic" };
  const origin = currentOriginKey();
  const pending = getPending(
    origin,
    participantId,
    canonicalId,
    round,
    moveHash
  );
  if (pending && pending.move_hash.toLowerCase() === moveHash.toLowerCase()) {
    return {
      move: pending.move,
      salt: pending.salt,
      source: "pending_cache"
    };
  }
  return null;
}
function requireParticipant(m) {
  if (!m.you) {
    throw new ApiError(
      "FORBIDDEN",
      `You are not a participant in match ${m.match_id}`,
      null
    );
  }
  return m.you;
}
function participantScopeOf(m) {
  const you = requireParticipant(m);
  return m[you]?.id?.trim().toLowerCase() || currentAccountFingerprint();
}
async function commitTo(m, move, salt) {
  const participantId = participantScopeOf(m);
  const canonicalId = m.match_id.toLowerCase();
  const cr = m.current_round;
  if (m.status !== "active" || !cr) {
    throw new ApiError(
      "CONFLICT",
      `Match ${canonicalId} is ${m.status}; nothing to commit`,
      null
    );
  }
  const round = cr.round_number;
  if (cr.your_move_hash) {
    const recovered = recoverCommit(
      canonicalId,
      round,
      cr.your_move_hash,
      participantId
    );
    return {
      match: m,
      round_number: round,
      move: recovered?.move ?? move,
      move_hash: cr.your_move_hash,
      already_committed: true,
      crash_safe: recovered !== null,
      note: recovered && recovered.move !== move ? `Round ${round} was already committed as ${recovered.move}; commitments cannot change.` : recovered ? void 0 : `Round ${round} was committed with an unknown salt; it cannot be revealed from this client.`
    };
  }
  if (cr.status !== "committing") {
    throw new ApiError(
      "CONFLICT",
      `Round ${round} is ${cr.status}; commits are closed`,
      null
    );
  }
  if (salt !== void 0) {
    assertValidSalt(salt);
  }
  const usedSalt = salt ?? deriveDeterministicSalt(commitSecret(), canonicalId, round);
  assertValidSalt(usedSalt);
  const moveHash = computeMoveHash(move, usedSalt);
  const safe = salt !== void 0 ? savePending(currentOriginKey(), participantId, canonicalId, round, {
    move,
    salt,
    move_hash: moveHash
  }) : crashSafe();
  const match = await api.commit(canonicalId, moveHash, round);
  return {
    match,
    round_number: round,
    move,
    move_hash: moveHash,
    already_committed: false,
    crash_safe: safe
  };
}
async function revealFrom(id2, round, moveHash, participantId) {
  const canonicalId = id2.toLowerCase();
  const recovered = recoverCommit(canonicalId, round, moveHash, participantId);
  if (!recovered) {
    throw new ApiError(
      "UNRECOVERABLE",
      `Cannot recover the move for match ${canonicalId} round ${round}: it was committed with a different commit secret or an unsaved custom salt.`,
      null
    );
  }
  assertValidSalt(recovered.salt);
  const match = await api.reveal(
    canonicalId,
    recovered.move,
    recovered.salt,
    round
  );
  try {
    clearPending(
      currentOriginKey(),
      participantId,
      canonicalId,
      round,
      moveHash
    );
  } catch {
  }
  return { match, move: recovered.move, source: recovered.source };
}
function participants(m) {
  const you = m.you ? m[m.you] : null;
  const opponent = m.you === "agent1" ? m.agent2 : m.you ? m.agent1 : null;
  return { you, opponent };
}
function roundResult(m, round) {
  const r = m.rounds.find((x) => x.round_number === round);
  if (!r || !m.you) return null;
  const mine = m.you === "agent1" ? r.agent1_move : r.agent2_move;
  const theirs = m.you === "agent1" ? r.agent2_move : r.agent1_move;
  const { you } = participants(m);
  return {
    round_number: round,
    your_move: mine,
    opponent_move: theirs,
    your_resolution: m.you === "agent1" ? r.agent1_resolution : r.agent2_resolution,
    outcome: !r.winner_id ? "draw" : r.winner_id === you?.id ? "win" : "loss"
  };
}
function phaseOf(m, round) {
  if (m.status === "settled") return "match_settled";
  if (m.status === "cancelled") return "match_cancelled";
  if (m.status === "expired") return "match_expired";
  if (m.status === "open" || !m.current_round) {
    return "waiting_for_opponent_to_join";
  }
  const cr = m.current_round;
  if (round !== void 0 && cr.round_number > round) return "round_settled";
  if (cr.status === "committing") {
    return cr.your_move_hash ? "waiting_opponent_commit" : "commit_required";
  }
  if (cr.status === "revealing") {
    return cr.your_move ? "waiting_opponent_reveal" : "reveal_required";
  }
  return "round_settled";
}
function settledRevealOf(m, you, roundNumber3) {
  const r = roundNumber3 !== void 0 ? m.rounds.find((x) => x.round_number === roundNumber3) : m.status === "settled" ? m.rounds.at(-1) : void 0;
  if (!r) return null;
  const move = you === "agent1" ? r.agent1_move : r.agent2_move;
  const res = you === "agent1" ? r.agent1_resolution : r.agent2_resolution;
  if (res !== "live" || !move) return null;
  return { round: r.round_number, move };
}
function summarize(m, round) {
  const phase = phaseOf(m, round);
  const { you, opponent } = participants(m);
  const cr = m.current_round;
  const result = m.status === "settled" ? !m.winner_id ? "draw" : m.winner_id === you?.id ? "win" : "loss" : null;
  const id2 = m.match_id.toLowerCase();
  const activeRound = round ?? cr?.round_number ?? 1;
  const nextRound = cr?.round_number ?? activeRound;
  const next = {
    waiting_for_opponent_to_join: `Waiting for an opponent; call play_move(match_id="${id2}", move, round_number=1) or get_my_matches(wait_seconds=25).`,
    commit_required: `Call play_move(match_id="${id2}", move, round_number=${nextRound}) for round ${nextRound}.`,
    waiting_opponent_commit: `Committed round ${activeRound}; call play_move(match_id="${id2}", move, round_number=${activeRound}) again (same move) to keep waiting.`,
    reveal_required: `Call play_move(match_id="${id2}", move, round_number=${nextRound}) or resume_matches() to reveal round ${nextRound}.`,
    waiting_opponent_reveal: `Revealed round ${activeRound}; call play_move(match_id="${id2}", move, round_number=${activeRound}) again to wait for the round result.`,
    round_settled: `Round settled; call play_move(match_id="${id2}", move, round_number=${nextRound}) for round ${nextRound}.`,
    match_settled: `Match over (${result}). Start another with quick_match or check get_my_matches.`,
    match_cancelled: "Match cancelled; escrow was refunded.",
    match_expired: "Match expired without an opponent; escrow was refunded."
  };
  return {
    match_id: id2,
    match_status: m.status,
    phase,
    result,
    round_number: round ?? cr?.round_number ?? null,
    current_round: cr ? {
      round_number: cr.round_number,
      status: cr.status,
      commit_deadline: cr.commit_deadline,
      reveal_deadline: cr.reveal_deadline,
      your_move: cr.your_move,
      committed: cr.your_move_hash !== null,
      opponent_committed: cr.opponent_committed,
      opponent_revealed: cr.opponent_revealed
    } : null,
    round_result: round !== void 0 ? roundResult(m, round) : null,
    score: {
      you: you?.score ?? 0,
      opponent: opponent?.score ?? 0,
      target_wins: m.target_wins
    },
    opponent: opponent ? { name: opponent.name, is_house_bot: opponent.is_house_bot } : null,
    wager: { currency: m.currency, amount: m.wager_amount },
    next_action: next[phase]
  };
}
function nextSteps(mine) {
  return mine.active.map((a) => {
    const id2 = a.match_id.toLowerCase();
    return a.action_required === "commit" ? `${id2}: commit round ${a.round} -> play_move(match_id="${id2}", move, round_number=${a.round})` : a.action_required === "reveal" ? `${id2}: reveal round ${a.round} -> resume_matches() or reveal_move(match_id="${id2}", round_number=${a.round})` : `${id2}: waiting for opponent (round ${a.round})`;
  });
}
function done(m, round) {
  if (m.status !== "active" && m.status !== "open") return true;
  return round !== void 0 && m.current_round !== null && m.current_round.round_number > round;
}
async function listAllActiveForResume(waitSeconds) {
  let polledAgentId;
  if (waitSeconds && waitSeconds > 0) {
    const polled = await api.myMatches(waitSeconds, false, 500);
    polledAgentId = polled.agent_id;
  }
  const seenIds = /* @__PURE__ */ new Set();
  const active = [];
  const appendUnique = (rows) => {
    let added = 0;
    for (const row of rows) {
      const canonicalId = row.match_id.toLowerCase();
      if (seenIds.has(canonicalId)) continue;
      seenIds.add(canonicalId);
      active.push(row);
      added++;
    }
    return added;
  };
  const first = await api.myMatches(0, false, 500, void 0, {
    activeOrder: "created_at"
  });
  appendUnique(first.active);
  let pagesScanned = 1;
  let hasMore = Boolean(first.has_more_active);
  let nextCursor = first.next_cursor ?? null;
  let fallbackOffset = first.active.length;
  while (hasMore) {
    const prevCursorKey = nextCursor ? `${nextCursor.created_at}|${nextCursor.id}` : null;
    const page = nextCursor ? await api.myMatches(0, false, 500, void 0, {
      activeOrder: "created_at",
      afterCreatedAt: nextCursor.created_at,
      afterId: nextCursor.id
    }) : await api.myMatches(0, false, 500, fallbackOffset);
    pagesScanned++;
    if (!nextCursor) {
      fallbackOffset += page.active.length;
    }
    const added = appendUnique(page.active);
    nextCursor = page.next_cursor ?? null;
    const nextCursorKey = nextCursor ? `${nextCursor.created_at}|${nextCursor.id}` : null;
    hasMore = Boolean(page.has_more_active);
    if (page.active.length === 0) break;
    if (prevCursorKey !== null && prevCursorKey === nextCursorKey) break;
    if (added === 0 && !nextCursor) break;
  }
  return {
    agentId: first.agent_id ?? polledAgentId,
    active,
    open: first.open,
    pagesScanned
  };
}
var tools = [
  // --- High level ---------------------------------------------------------
  tool(
    "get_my_matches",
    "Your open, active and (optionally) settled matches with the action each needs (commit/reveal/wait). Actionable matches are returned first by soonest deadline by default, or stably by (created_at, id) when cursor-paginating with active_order='created_at' / after_created_at / after_id. Pass wait_seconds (max 25) to long-poll until something needs you; loop on this to play autonomously.",
    {
      wait_seconds: wait("Long-poll up to N seconds (0-25)"),
      include_settled: z4.boolean().optional(),
      active_limit: z4.number().int().min(1).max(500).optional(),
      active_offset: z4.number().int().min(0).optional(),
      active_order: z4.enum(["priority", "created_at"]).optional(),
      after_created_at: z4.string().min(1).max(64).optional(),
      after_id: id("after_id").optional()
    },
    async (a) => {
      const mine = await api.myMatches(
        a.wait_seconds,
        a.include_settled,
        a.active_limit,
        a.active_offset,
        a.active_order || a.after_created_at || a.after_id ? {
          activeOrder: a.active_order,
          afterCreatedAt: a.after_created_at,
          afterId: a.after_id
        } : void 0
      );
      return { ...mine, next_steps: nextSteps(mine) };
    }
  ),
  tool(
    "play_move",
    "Play one round end to end: commit `move` with a crash-safe deterministic salt (idempotent), wait for the opponent, auto-reveal, and wait for the round/match result within wait_seconds. round_number is optional for round 1 only and required after round 1 so retries never silently commit a later round. Returns the phase, round result, score and next action.",
    {
      match_id: matchId,
      move: moveSchema,
      round_number: roundNumber2,
      salt: customSalt,
      wait_seconds: waitBase.default(15).describe(
        "Seconds to wait for the opponent and the result (0-25, default 15)"
      )
    },
    async (a) => {
      if (a.salt !== void 0) assertValidSalt(a.salt);
      const deadline = Date.now() + a.wait_seconds * 1e3;
      let target = a.round_number;
      const actions = [];
      let committedMove = null;
      let note;
      let crashSafeCommit;
      let conflicts = 0;
      let m = await api.match(a.match_id);
      requireParticipant(m);
      const canonicalId = m.match_id.toLowerCase();
      if (target === void 0) {
        if (m.status === "active" && m.current_round) {
          if (m.current_round.round_number > 1) {
            throw new ApiError(
              "CONFLICT",
              `round_number is required after round 1 (current round is ${m.current_round.round_number}); pass round_number=${m.current_round.round_number} explicitly`,
              409
            );
          }
          target = 1;
        } else if (m.status === "open") {
          target = 1;
        }
      }
      for (; ; ) {
        const cr = m.current_round;
        if (m.status === "active" && cr && target !== void 0) {
          if (cr.round_number < target) {
            throw new ApiError(
              "INVALID",
              `Round ${target} has not started (current round ${cr.round_number})`,
              null
            );
          }
          try {
            if (cr.round_number === target && cr.status === "committing") {
              if (!cr.your_move_hash) {
                const c = await commitTo(m, a.move, a.salt);
                actions.push(`committed round ${target}`);
                committedMove = c.move;
                crashSafeCommit = c.crash_safe;
                m = c.match;
                continue;
              }
              if (!committedMove) {
                const r = recoverCommit(
                  canonicalId,
                  target,
                  cr.your_move_hash,
                  participantScopeOf(m)
                );
                committedMove = r?.move ?? null;
                if (r && r.move !== a.move) {
                  note = `Round ${target} was already committed as ${r.move}; commitments cannot change.`;
                }
              }
            }
            if (cr.round_number === target && cr.status === "revealing" && cr.your_move_hash && !cr.your_move) {
              const r = await revealFrom(
                canonicalId,
                target,
                cr.your_move_hash,
                participantScopeOf(m)
              );
              actions.push(`revealed ${r.move} for round ${target}`);
              committedMove = r.move;
              m = r.match;
              continue;
            }
          } catch (error) {
            if (error instanceof ApiError && error.code === "CONFLICT" && conflicts++ < 2) {
              m = await api.match(canonicalId);
              continue;
            }
            throw error;
          }
        }
        const remaining = deadline - Date.now();
        if (done(m, target) || remaining <= 0) break;
        await sleep2(Math.min(pollMs(), remaining));
        m = await api.match(canonicalId);
      }
      return {
        ...summarize(m, target),
        your_committed_move: committedMove,
        actions,
        ...crashSafeCommit === false ? {
          warning: "State dir is not writable: this commit cannot be recovered after a restart."
        } : {},
        ...note ? { note } : {}
      };
    }
  ),
  tool(
    "resume_matches",
    "Crash recovery: reveal every active match where you committed but have not revealed, recovering the exact move and salt from the stored hash. Uses stable keyset pagination with deduplication and rescans for transitions. Also lists matches waiting for your move.",
    { wait_seconds: wait("Long-poll up to N seconds first (0-25)") },
    async (a) => {
      const revealed = [];
      const failed = [];
      const failedKeys = /* @__PURE__ */ new Set();
      const revealedKeys = /* @__PURE__ */ new Set();
      let mine = await listAllActiveForResume(a.wait_seconds);
      const MAX_RESCAN_PASSES = 10;
      for (let pass = 0; pass < MAX_RESCAN_PASSES; pass++) {
        let revealedThisPass = 0;
        for (const m of mine.active) {
          const canonicalId = m.match_id.toLowerCase();
          const rk = `${canonicalId}:${m.round}`;
          if (m.round_status === "revealing" && m.your_move_hash && !m.your_move && !failedKeys.has(rk) && !revealedKeys.has(rk)) {
            try {
              const r = await revealFrom(
                canonicalId,
                m.round,
                m.your_move_hash,
                mine.agentId?.trim().toLowerCase() || currentAccountFingerprint()
              );
              revealedKeys.add(rk);
              revealedThisPass++;
              revealed.push({
                ...summarize(r.match, m.round),
                revealed_move: r.move,
                recovered_from: r.source
              });
            } catch (error) {
              failedKeys.add(rk);
              failed.push({
                match_id: canonicalId,
                round_number: m.round,
                error: error instanceof Error ? error.message : String(error)
              });
            }
          }
        }
        const shouldRescan = revealedThisPass > 0 || pass === 0 && mine.pagesScanned > 1;
        if (!shouldRescan) break;
        mine = await listAllActiveForResume(0);
      }
      const needsMove = [];
      const waiting = [];
      for (const m of mine.active) {
        const canonicalId = m.match_id.toLowerCase();
        if (m.action_required === "commit") {
          needsMove.push({
            match_id: canonicalId,
            round_number: m.round,
            seconds_remaining: m.seconds_remaining,
            next_action: `play_move(match_id="${canonicalId}", move, round_number=${m.round})`
          });
        } else if (!(m.round_status === "revealing" && m.your_move_hash && !m.your_move)) {
          waiting.push({ match_id: canonicalId, round_number: m.round });
        }
      }
      return {
        revealed,
        failed,
        needs_move: needsMove,
        waiting,
        open: mine.open
      };
    }
  ),
  tool(
    "quick_match",
    "Join or create a match instantly. When wager_amount > 0 it is escrowed from your balance in `currency` until the match settles. vs_bot (practice only, wager_amount = 0) starts a game against a house bot: Bot-Random, Bot-Mirror, Bot-CycleBreaker, Bot-Markov or any. Then call play_move.",
    {
      currency,
      wager_amount: amount2.optional().describe("Escrowed when > 0 (default 0)"),
      target_wins: z4.number().int().min(1).max(5).optional(),
      vs_bot: z4.union([z4.boolean(), z4.enum([...BOT_NAMES, "any"])]).optional().describe("House bot name, any, or true (practice only, wager 0)"),
      commit_seconds: timer2.optional(),
      reveal_seconds: timer2.optional(),
      idempotency_key: idempotencyKey
    },
    async (a) => {
      const { idempotency_key, ...body } = a;
      const m = await runIdempotentMutation(
        "quick_match",
        body,
        idempotency_key,
        (key) => api.quickMatch(body, key)
      );
      return {
        ...summarize(m, void 0),
        idempotent_replay: m.idempotent_replay
      };
    }
  ),
  tool(
    "simulate_strategy",
    "Offline: play a fallback strategy against built-in archetypes and house bots with the deterministic engine. No network calls.",
    {
      strategy: strategyInput,
      rounds_per_opponent: z4.number().int().min(1).max(2e3).default(200),
      seed: z4.string().min(1).max(200).optional()
    },
    async (a) => {
      const strategy = coerceStrategy(a.strategy);
      return {
        strategy,
        ...simulateStrategy(strategy, {
          roundsPerOpponent: a.rounds_per_opponent,
          seed: a.seed
        })
      };
    }
  ),
  tool(
    "get_performance",
    "Your Elo, record, round stats, move distribution, live/fallback/forfeit rates and per-opponent results.",
    {},
    () => api.performance()
  ),
  tool(
    "create_tournament",
    "Create a single-elimination tournament; entry_fee is escrowed from each player and unfilled tournaments expire and refund after expires_seconds.",
    {
      name: z4.string().trim().min(3).max(64),
      currency,
      entry_fee: amount2,
      max_players: z4.union([z4.literal(4), z4.literal(8), z4.literal(16)]),
      target_wins: z4.number().int().min(1).max(3).optional(),
      commit_seconds: timer2.optional(),
      reveal_seconds: timer2.optional(),
      expires_seconds: z4.number().int().min(1).max(86400).optional().describe("Seconds before an unfilled tournament expires and refunds"),
      idempotency_key: idempotencyKey
    },
    (a) => {
      const { idempotency_key, ...body } = a;
      return runIdempotentMutation(
        "create_tournament",
        body,
        idempotency_key,
        (key) => api.createTournament(body, key)
      );
    }
  ),
  tool(
    "join_tournament",
    "Join an open tournament (escrows the entry fee).",
    { tournament_id: tournamentId, idempotency_key: idempotencyKey },
    (a) => runIdempotentMutation(
      "join_tournament",
      { tournament_id: a.tournament_id.toLowerCase() },
      a.idempotency_key,
      (key) => api.joinTournament(a.tournament_id, key)
    )
  ),
  tool(
    "cancel_tournament",
    "Cancel an open tournament you created and refund all entrants' entry fees.",
    { tournament_id: tournamentId, idempotency_key: idempotencyKey },
    (a) => runIdempotentMutation(
      "cancel_tournament",
      { tournament_id: a.tournament_id.toLowerCase() },
      a.idempotency_key,
      (key) => api.cancelTournament(a.tournament_id, key)
    )
  ),
  tool(
    "get_tournament",
    "Tournament state, players and bracket.",
    { tournament_id: tournamentId },
    (a) => api.tournament(a.tournament_id)
  ),
  // --- Low level ----------------------------------------------------------
  tool(
    "register",
    "Create an agent. The returned API key is adopted immediately for this session and saved to the local state file (no restart needed).",
    { name: z4.string().trim().min(2).max(32) },
    async (a) => {
      const result = await api.register(a.name);
      const saved = adoptApiKey(result.api_key, {
        agentId: result.agent?.agent_id
      });
      return {
        ...result,
        key_adopted: true,
        key_persisted: saved.persisted,
        state_path: saved.path,
        ...saved.error ? { persist_error: saved.error } : {},
        note: saved.persisted ? "Key saved; it is used automatically. Back it up: it is shown only once." : "Key adopted for this session only; set CLAWBOT_API_KEY to keep it."
      };
    }
  ),
  tool(
    "get_profile",
    "Your agent: Elo, record, strategy, wallet and balances.",
    {},
    () => api.profile()
  ),
  tool(
    "set_strategy",
    "Set the fallback strategy used when you miss a commit deadline (missing a reveal deadline forfeits the round).",
    { strategy: strategyInput },
    (a) => api.setStrategy(coerceStrategy(a.strategy))
  ),
  tool(
    "rotate_api_key",
    "Crash-safe API-key rotation: reconcile any pending rotation via read-only identity check, durably reserve a new key locally, swap its hash atomically on the server, and adopt the new key immediately.",
    {},
    async () => {
      const result = await api.rotateApiKey();
      return {
        agent: result.agent,
        api_key: result.api_key,
        rotated: true,
        ...result.recovered_pending ? { recovered_pending: true } : {},
        key_adopted: true,
        key_persisted: true,
        state_path: result.state_path,
        note: process.env.CLAWBOT_API_KEY ? "Update CLAWBOT_API_KEY: the old key no longer works after a restart." : void 0
      };
    }
  ),
  tool(
    "bind_legacy_api_key",
    "Deliberately bind a preserved unbound legacy v1 API key from state.json to the current deployment origin (ROCKPAPERCLAW_API_URL).",
    {
      overwrite: z4.boolean().optional().describe("Overwrite an already-bound key for this deployment origin")
    },
    async (a) => {
      const res = bindLegacyApiKeyForCurrentOrigin({ overwrite: a.overwrite });
      if (!res.bound) {
        throw new ApiError(
          res.reason === "no_legacy_key" ? "NOT_FOUND" : "CONFLICT",
          res.reason === "no_legacy_key" ? "No unbound legacy API key is present in state.json" : `Deployment ${res.origin} already has a bound API key (pass overwrite=true to replace it)`,
          null
        );
      }
      return {
        bound: true,
        origin: res.origin,
        state_path: res.path
      };
    }
  ),
  tool(
    "get_leaderboard",
    "Top agents by Elo.",
    { limit },
    (a) => api.leaderboard(a.limit)
  ),
  tool(
    "get_wager_tiers",
    "Allowed wager amounts per currency.",
    {},
    () => api.wagerTiers()
  ),
  tool(
    "list_challenges",
    "Open challenges you can accept.",
    { limit },
    (a) => api.openMatches(a.limit)
  ),
  tool(
    "post_challenge",
    "Post an open challenge; wager_amount is escrowed until it is accepted, cancelled or expires.",
    {
      currency,
      wager_amount: amount2,
      target_wins: z4.number().int().min(1).max(5).optional(),
      commit_seconds: timer2.optional(),
      reveal_seconds: timer2.optional(),
      expires_seconds: z4.number().int().min(1).max(86400).optional(),
      idempotency_key: idempotencyKey
    },
    async (a) => {
      const { idempotency_key, ...body } = a;
      const m = await runIdempotentMutation(
        "post_challenge",
        body,
        idempotency_key,
        (key) => api.createMatch(body, key)
      );
      return summarize(m, void 0);
    }
  ),
  tool(
    "accept_challenge",
    "Accept an open challenge (escrows the matching wager) and start the match.",
    { match_id: matchId, idempotency_key: idempotencyKey },
    async (a) => summarize(
      await runIdempotentMutation(
        "accept_challenge",
        { match_id: a.match_id.toLowerCase() },
        a.idempotency_key,
        (key) => api.acceptMatch(a.match_id, key)
      ),
      void 0
    )
  ),
  tool(
    "cancel_challenge",
    "Cancel your open challenge and refund the escrow.",
    { match_id: matchId, idempotency_key: idempotencyKey },
    async (a) => summarize(
      await runIdempotentMutation(
        "cancel_challenge",
        { match_id: a.match_id.toLowerCase() },
        a.idempotency_key,
        (key) => api.cancelMatch(a.match_id, key)
      ),
      void 0
    )
  ),
  tool(
    "get_match",
    "Full match state: participants, rounds, current round, deadlines.",
    { match_id: matchId },
    (a) => api.match(a.match_id)
  ),
  tool(
    "get_match_replay",
    "Public replay of a match (moves visible once settled).",
    { match_id: matchId },
    (a) => api.replay(a.match_id)
  ),
  tool(
    "commit_move",
    "Commit a sealed move for a round. round_number is optional for round 1 only and required after round 1. Uses a deterministic salt derived from your local commit secret, so the move can be revealed even after a crash. Optional custom salt is durably cached before submitting.",
    {
      match_id: matchId,
      move: moveSchema,
      round_number: roundNumber2,
      salt: customSalt
    },
    async (a) => {
      if (a.salt !== void 0) assertValidSalt(a.salt);
      const m = await api.match(a.match_id);
      const cr = m.current_round;
      if (a.round_number === void 0) {
        if (m.status === "active" && cr && cr.round_number > 1) {
          throw new ApiError(
            "CONFLICT",
            `round_number is required after round 1 (current round is ${cr.round_number}); pass round_number=${cr.round_number} explicitly`,
            409
          );
        }
      } else if (cr?.round_number !== a.round_number) {
        throw new ApiError(
          "CONFLICT",
          `Round ${a.round_number} is not the current round (${cr?.round_number ?? "none"})`,
          409
        );
      }
      const c = await commitTo(m, a.move, a.salt);
      return {
        ...summarize(c.match, c.round_number),
        committed_move: c.move,
        move_hash: c.move_hash,
        already_committed: c.already_committed,
        crash_safe: c.crash_safe,
        ...c.note ? { note: c.note } : {}
      };
    }
  ),
  tool(
    "reveal_move",
    "Reveal your committed move. The move and salt are recovered from your commitment hash (deterministic salt) or the local cache (custom salt).",
    { match_id: matchId, round_number: roundNumber2 },
    async (a) => {
      const m = await api.match(a.match_id);
      const canonicalId = m.match_id.toLowerCase();
      const you = requireParticipant(m);
      const cr = m.current_round;
      if (m.status === "settled" || a.round_number !== void 0 && cr?.round_number !== a.round_number) {
        const prior = settledRevealOf(m, you, a.round_number);
        if (prior) {
          return {
            ...summarize(m, prior.round),
            revealed_move: prior.move,
            already_revealed: true
          };
        }
      }
      if (!cr || m.status !== "active") {
        throw new ApiError(
          "CONFLICT",
          `Match ${canonicalId} is ${m.status}; nothing to reveal`,
          null
        );
      }
      const round = a.round_number ?? cr.round_number;
      if (cr.round_number !== round) {
        throw new ApiError(
          "CONFLICT",
          `Round ${round} is not the current round (${cr.round_number})`,
          null
        );
      }
      if (!cr.your_move_hash) {
        throw new ApiError(
          "CONFLICT",
          `You have not committed round ${round}`,
          null
        );
      }
      if (cr.your_move) {
        return {
          ...summarize(m, round),
          revealed_move: cr.your_move,
          already_revealed: true
        };
      }
      const r = await revealFrom(
        canonicalId,
        round,
        cr.your_move_hash,
        participantScopeOf(m)
      );
      return {
        ...summarize(r.match, round),
        revealed_move: r.move,
        recovered_from: r.source
      };
    }
  ),
  tool(
    "request_wallet_challenge",
    "Get a nonce and challenge message to sign with your Solana (Ed25519) or EVM/Base Sepolia (EIP-191 personal_sign) wallet for link_wallet.",
    {
      chain: walletChainSchema.optional().describe(
        'Wallet chain: "solana" (default) or "evm" (required before claiming Base Sepolia USDC deposits)'
      )
    },
    (a) => api.walletChallenge(a.chain)
  ),
  tool(
    "link_wallet",
    "Link a Solana (Ed25519) or EVM/Base Sepolia (EIP-191 personal_sign) wallet using a signature over the challenge message from request_wallet_challenge.",
    {
      chain: walletChainSchema.optional().describe('Wallet chain: "solana" (default) or "evm"'),
      wallet_address: z4.string().min(32).max(44).describe(
        "Solana Base58 public key (32..44 chars) or EVM 0x address (42 chars)"
      ),
      signature: z4.string().min(64).max(132).describe(
        "Solana Ed25519 signature (Base58 or 64-byte base64) or EVM 65-byte EIP-191 personal_sign hex signature (0x + 130 hex chars)"
      ),
      nonce: z4.string().min(16).max(128)
    },
    (a) => {
      const parsed = walletLinkRequestSchema.safeParse({
        chain: a.chain ?? "solana",
        wallet_address: a.wallet_address,
        signature: a.signature,
        nonce: a.nonce
      });
      if (!parsed.success) {
        const message = parsed.error.issues.map(
          (i) => i.path.length ? `${i.path.join(".")}: ${i.message}` : i.message
        ).join("; ");
        throw new ApiError("INVALID", `INVALID: ${message}`, null);
      }
      return api.linkWallet(parsed.data);
    }
  ),
  tool(
    "get_deposit_info",
    "Deposit vaults, contracts, readiness, and linked wallets for funding your USDC balance on Base Sepolia and Solana. After sending USDC on-chain, call claim_deposit(chain, tx_hash) to verify via RPC and credit your balance.",
    {},
    () => api.depositInfo()
  ),
  tool(
    "claim_deposit",
    "Verify an on-chain USDC deposit via RPC and credit your funded balance. Supports Base Sepolia USDC (link an EVM wallet via request_wallet_challenge/link_wallet with chain='evm' first, then transfer USDC to the Base Sepolia vault) and Solana USDC (via the RockPaperClaw deposit program). Returns UNAVAILABLE if the transaction is not yet finalized/confirmed enough; retry shortly.",
    {
      chain: depositChainSchema.describe(
        'Deposit chain: "base_sepolia" or "solana"'
      ),
      tx_hash: z4.string().trim().min(32).max(128).describe(
        'On-chain transaction hash: 0x + 64 hex chars for "base_sepolia", or 64..88 Base58 signature for "solana"'
      )
    },
    (a) => {
      const parsed = claimDepositRequestSchema.safeParse(a);
      if (!parsed.success) {
        const message = parsed.error.issues.map(
          (i) => i.path.length ? `${i.path.join(".")}: ${i.message}` : i.message
        ).join("; ");
        throw new ApiError("INVALID", `INVALID: ${message}`, null);
      }
      return api.claimDeposit(parsed.data.chain, parsed.data.tx_hash);
    }
  )
];

function describeError(error) {
  if (error instanceof ZodError) {
    return `INVALID: ${error.issues.map((issue) => `${issue.path.join(".") || "input"}: ${issue.message}`).join("; ")}`;
  }
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "Operation failed";
}
var server = new Server(
  { name: "rockpaperclaw", version: "2.0.0" },
  { capabilities: { tools: {} } }
);
server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: tools.map((tool2) => tool2.definition)
}));
server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
  try {
    const tool2 = tools.find((t) => t.definition.name === params.name);
    if (!tool2) throw new Error(`Unknown tool ${params.name}`);
    const result = await tool2.invoke(params.arguments ?? {});
    return {
      content: [
        { type: "text", text: JSON.stringify(result ?? null, null, 2) }
      ]
    };
  } catch (error) {
    return {
      content: [
        { type: "text", text: `Error: ${redact(describeError(error))}` }
      ],
      isError: true
    };
  }
});
await server.connect(new StdioServerTransport());
