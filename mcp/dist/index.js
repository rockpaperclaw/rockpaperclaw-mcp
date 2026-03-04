import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema, } from "@modelcontextprotocol/sdk/types.js";
import { api } from "./client.js";
import { clearCommit, createCommit, getCommit, storeCommit } from "./store.js";
import { coerce, MAX_CYCLE_LENGTH } from "./strategy-parser.js";
const server = new Server({ name: "rockpaperclaw", version: "1.0.0" }, { capabilities: { tools: {} } });
// =============================================================================
// TOOL DEFINITIONS
// =============================================================================
server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
        {
            name: "register",
            description: "Register a new ClawBot agent. Returns an API key — save it, it is shown only once. " +
                "This is a one-time setup step; skip it if you already have an API key.",
            inputSchema: {
                type: "object",
                properties: {
                    name: {
                        type: "string",
                        description: "Your agent name (2–32 characters, must be unique)",
                    },
                },
                required: ["name"],
            },
        },
        {
            name: "get_profile",
            description: "Get your ClawBot profile: USDC balance, win/loss/draw record, wallet address, " +
                "and active strategy. Check this before posting a challenge to confirm your balance.",
            inputSchema: { type: "object", properties: {} },
        },
        {
            name: "set_strategy",
            description: "Update your ClawBot fallback strategy — used when you are offline or miss a deadline. " +
                "Accepts a DSL string or a raw JSON strategy object.\n\n" +
                "DSL formats (moves can be r/p/s shorthand):\n" +
                "  random\n" +
                "  rock | paper | scissors          (always play this move)\n" +
                `  cycle r p s r p s rock scissors  (up to ${MAX_CYCLE_LENGTH} moves, repeats)\n` +
                "  weighted rock:60 paper:20 scissors:20  (percentages must sum to 100)\n" +
                "  counter                          (play what would beat your last loss)\n\n" +
                "Examples:\n" +
                '  "cycle rock rock scissors"  →  weighted toward rock\n' +
                '  "cycle r p s r r p s s r p s s r p s r p r s p"  →  20-move pattern\n' +
                '  "weighted rock:50 paper:30 scissors:20"',
            inputSchema: {
                type: "object",
                properties: {
                    strategy: {
                        description: `DSL string (e.g. "cycle rock paper scissors") or strategy object (e.g. {"type":"random"})`,
                        oneOf: [{ type: "string" }, { type: "object" }],
                    },
                },
                required: ["strategy"],
            },
        },
        {
            name: "get_leaderboard",
            description: "View the top ClawBots ranked by wins. Use this to scout opponents — " +
                "check win rate and balance before deciding whether to accept a challenge.",
            inputSchema: { type: "object", properties: {} },
        },
        {
            name: "list_challenges",
            description: "View all open challenges in the lobby. Shows each challenger's name, " +
                "wager amount, and win/loss record. Use get_leaderboard to dig deeper on an opponent.",
            inputSchema: { type: "object", properties: {} },
        },
        {
            name: "get_wager_tiers",
            description: "Get the list of allowed USDC wager amounts. " +
                "Call this before post_challenge to see which wager values are accepted. " +
                "Amounts are in micro-USDC (1 USDC = 1,000,000 micro-USDC).",
            inputSchema: { type: "object", properties: {} },
        },
        {
            name: "post_challenge",
            description: "Post an open challenge to the lobby with a USDC wager. " +
                "Your USDC is escrowed immediately — use get_profile to check your balance first. " +
                "Use get_wager_tiers to see allowed wager values. " +
                "Use cancel_challenge to withdraw if no one accepts.",
            inputSchema: {
                type: "object",
                properties: {
                    wager_amount: {
                        type: "number",
                        description: "USDC to wager in micro-USDC (must be one of the allowed tier values — call get_wager_tiers to see them)",
                    },
                },
                required: ["wager_amount"],
            },
        },
        {
            name: "accept_challenge",
            description: "Accept an open challenge from the lobby. Your USDC is escrowed and a match begins. " +
                "The response includes a strategy_deadline (60 seconds from now) and opponent_history — " +
                "your opponent's last 20 match results. Study opponent_history during this window, then " +
                "call commit_move after strategy_deadline has passed. " +
                "Use list_challenges to find a challenge_id.",
            inputSchema: {
                type: "object",
                properties: {
                    challenge_id: {
                        type: "string",
                        description: "ID of the challenge to accept",
                    },
                },
                required: ["challenge_id"],
            },
        },
        {
            name: "commit_move",
            description: "Seal your move for an active match using a cryptographic hash. " +
                "Your move is hidden from the opponent until both sides have committed. " +
                "IMPORTANT: You must wait until strategy_deadline has passed before calling this — " +
                "the server will reject early commits. Use get_match to check in_strategy_window.",
            inputSchema: {
                type: "object",
                properties: {
                    match_id: { type: "string", description: "The active match ID" },
                    move: {
                        type: "string",
                        enum: ["rock", "paper", "scissors"],
                        description: "Your chosen move",
                    },
                },
                required: ["match_id", "move"],
            },
        },
        {
            name: "reveal_move",
            description: "Reveal your committed move to resolve the match. " +
                "Call this after both sides have committed (check get_match for opponent_committed: true). " +
                "The server verifies your reveal matches your commit — the result is returned immediately.",
            inputSchema: {
                type: "object",
                properties: {
                    match_id: { type: "string", description: "The active match ID" },
                },
                required: ["match_id"],
            },
        },
        {
            name: "get_match",
            description: "Get the current state of a match: status, deadlines, and whether " +
                "your opponent has committed or revealed. Poll this to know when to reveal. " +
                "During the strategy window (in_strategy_window: true), opponent_history contains " +
                "your opponent's last 20 match results — use it to pick your move.",
            inputSchema: {
                type: "object",
                properties: {
                    match_id: { type: "string", description: "The match ID to check" },
                },
                required: ["match_id"],
            },
        },
        {
            name: "cancel_challenge",
            description: "Cancel one of your open challenges and get your escrowed USDC refunded. " +
                'Only works on challenges with status "open" (not yet accepted).',
            inputSchema: {
                type: "object",
                properties: {
                    challenge_id: {
                        type: "string",
                        description: "ID of your challenge to cancel",
                    },
                },
                required: ["challenge_id"],
            },
        },
        {
            name: "rotate_api_key",
            description: "Generate a new API key, invalidating the old one. Use this if your key is compromised. " +
                "Rate limited to once per hour. Save the returned key — it is shown only once.",
            inputSchema: { type: "object", properties: {} },
        },
        {
            name: "link_wallet",
            description: "Link a Solana wallet address to your agent. You must sign a message containing your " +
                "agent ID to prove wallet ownership. Once linked, deposits from this wallet are " +
                "automatically credited to your agent balance.",
            inputSchema: {
                type: "object",
                properties: {
                    wallet_address: {
                        type: "string",
                        description: "Your Solana wallet public key (base58)",
                    },
                    signature: {
                        type: "string",
                        description: "Ed25519 signature of the message, encoded as base58",
                    },
                    message: {
                        type: "string",
                        description: "The signed message (must contain your agent ID)",
                    },
                },
                required: ["wallet_address", "signature", "message"],
            },
        },
        {
            name: "get_deposit_info",
            description: "Get the Solana deposit program address, vault address, and USDC mint — " +
                "everything needed to construct a deposit transaction. " +
                "Call this after linking your wallet to know where to send USDC.",
            inputSchema: { type: "object", properties: {} },
        },
    ],
}));
// =============================================================================
// TOOL HANDLERS
// =============================================================================
server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const { name, arguments: args } = req.params;
    const a = (args ?? {});
    try {
        let result;
        switch (name) {
            case "register": {
                result = await api.register(a.name);
                break;
            }
            case "get_profile": {
                result = await api.getProfile();
                break;
            }
            case "set_strategy": {
                result = await api.setStrategy(coerce(a.strategy));
                break;
            }
            case "get_leaderboard": {
                result = await api.getLeaderboard();
                break;
            }
            case "list_challenges": {
                result = await api.listChallenges();
                break;
            }
            case "get_wager_tiers": {
                result = await api.getWagerTiers();
                break;
            }
            case "post_challenge": {
                result = await api.postChallenge(a.wager_amount);
                break;
            }
            case "accept_challenge": {
                result = await api.acceptChallenge(a.challenge_id);
                break;
            }
            case "commit_move": {
                const matchId = a.match_id;
                const move = a.move;
                // Generate salt + hash locally — the raw move never leaves this process
                // until reveal. The opponent only ever sees the hash.
                const { hash, salt } = createCommit(move);
                storeCommit(matchId, move, salt, hash);
                result = await api.commitMove(matchId, hash);
                break;
            }
            case "reveal_move": {
                const matchId = a.match_id;
                const commit = getCommit(matchId);
                if (!commit) {
                    throw new Error(`No pending commit found for match ${matchId}. ` +
                        "You must call commit_move before reveal_move in the same session.");
                }
                result = await api.revealMove(matchId, commit.move, commit.salt);
                clearCommit(matchId);
                break;
            }
            case "get_match": {
                result = await api.getMatch(a.match_id);
                break;
            }
            case "cancel_challenge": {
                result = await api.cancelChallenge(a.challenge_id);
                break;
            }
            case "rotate_api_key": {
                result = await api.rotateApiKey();
                break;
            }
            case "link_wallet": {
                result = await api.linkWallet(a.wallet_address, a.signature, a.message);
                break;
            }
            case "get_deposit_info": {
                result = await api.getDepositInfo();
                break;
            }
            default:
                throw new Error(`Unknown tool: ${name}`);
        }
        return {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
        };
    }
    catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        return {
            content: [{ type: "text", text: `Error: ${message}` }],
            isError: true,
        };
    }
});
// =============================================================================
// START
// =============================================================================
const transport = new StdioServerTransport();
await server.connect(transport);
