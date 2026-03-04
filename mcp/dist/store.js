import { createHash, randomBytes } from "node:crypto";
// In-memory store of pending commits keyed by match_id.
// Lives for the duration of the MCP server process — commit and reveal
// must happen in the same session.
const pending = new Map();
export function createCommit(move) {
    const salt = randomBytes(16).toString("hex");
    const hash = createHash("sha256")
        .update(move + salt)
        .digest("hex");
    return { hash, salt };
}
export function storeCommit(matchId, move, salt, hash) {
    pending.set(matchId, { move, salt, hash });
}
export function getCommit(matchId) {
    return pending.get(matchId);
}
export function clearCommit(matchId) {
    pending.delete(matchId);
}
