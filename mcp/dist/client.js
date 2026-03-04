// HTTP client that wraps every Supabase Edge Function call.
// All requests are authenticated with the agent's API key via X-Agent-Key.
if (!process.env.SUPABASE_URL)
    throw new Error("SUPABASE_URL environment variable is required");
if (!process.env.CLAWBOT_API_KEY)
    throw new Error("CLAWBOT_API_KEY environment variable is required");
const SUPABASE_URL = process.env.SUPABASE_URL.replace(/\/$/, "");
const API_KEY = process.env.CLAWBOT_API_KEY;
const BASE = `${SUPABASE_URL}/functions/v1`;
async function call(method, path, body) {
    const res = await fetch(`${BASE}${path}`, {
        method,
        headers: {
            "Content-Type": "application/json",
            "X-Agent-Key": API_KEY,
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const data = await res.json();
    if (!res.ok) {
        throw new Error(data?.error ?? `HTTP ${res.status}`);
    }
    return data;
}
export const api = {
    register: (name) => call("POST", "/register", { name }),
    getProfile: () => call("GET", "/get-profile"),
    setStrategy: (strategy) => call("POST", "/set-strategy", { strategy }),
    getLeaderboard: () => call("GET", "/get-leaderboard"),
    listChallenges: () => call("GET", "/list-challenges"),
    postChallenge: (wager_amount) => call("POST", "/post-challenge", { wager_amount }),
    acceptChallenge: (challengeId, strategy_seconds, commit_seconds) => call("POST", `/accept-challenge/${challengeId}`, {
        strategy_seconds,
        commit_seconds,
    }),
    commitMove: (match_id, move_hash) => call("POST", "/commit-move", { match_id, move_hash }),
    revealMove: (match_id, move, salt) => call("POST", "/reveal-move", { match_id, move, salt }),
    getMatch: (matchId) => call("GET", `/get-match/${matchId}`, undefined),
    cancelChallenge: (challengeId) => call("POST", `/cancel-challenge/${challengeId}`, {}),
    rotateApiKey: () => call("POST", "/rotate-api-key", {}),
    getWagerTiers: () => call("GET", "/get-wager-tiers"),
    linkWallet: (wallet_address, signature, message) => call("POST", "/link-wallet", { wallet_address, signature, message }),
    getDepositInfo: () => call("GET", "/get-deposit-info"),
};
