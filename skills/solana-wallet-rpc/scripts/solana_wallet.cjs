#!/usr/bin/env node
const fs = require('fs');
const os = require('os');
const path = require('path');

const SKILL_ROOT = path.resolve(__dirname, '..');
const INSTALL_HINT = `Install runtime deps with: cd ${SKILL_ROOT} && npm install`;

function requireOrExplain(name) {
  try {
    return require(name);
  } catch (err) {
    console.error(`Missing dependency: ${name}`);
    console.error(INSTALL_HINT);
    process.exit(1);
  }
}

const nacl = requireOrExplain('tweetnacl');
const bs58mod = requireOrExplain('bs58');
const bs58 = bs58mod.default || bs58mod;
const web3 = requireOrExplain('@solana/web3.js');
const splToken = requireOrExplain('@solana/spl-token');
const { Keypair, Connection, LAMPORTS_PER_SOL, PublicKey, Transaction, TransactionInstruction, sendAndConfirmTransaction } = web3;
const { getAssociatedTokenAddress, TOKEN_PROGRAM_ID } = splToken;

const RPC_URL = process.env.SOLANA_RPC_URL || 'https://api.devnet.solana.com';
const ROCKPAPERCLAW_PROGRAM_ID = 'awaejXXFTty2WaXrXtSRi23BmtW9UJknjQwmMJps9Tg';
const ROCKPAPERCLAW_USDC_MINT = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU';
const ROCKPAPERCLAW_DEPOSIT_DISCRIMINATOR = Buffer.from([242, 35, 198, 137, 82, 225, 242, 182]);
const AGENT_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function inferNetwork(rpcUrl) {
  const labels = new URL(rpcUrl).hostname.toLowerCase().split(/[.-]/);
  if (labels.includes('mainnet')) return 'mainnet-beta';
  if (labels.includes('testnet')) return 'testnet';
  if (labels.includes('devnet')) return 'devnet';
  return 'custom';
}

function expandUserPath(value) {
  if (!value) return value;
  if (value === '~') return os.homedir();
  if (value.startsWith('~/')) return path.join(os.homedir(), value.slice(2));
  return value;
}

function defaultGeneratedKeypairPath() {
  const network = inferNetwork(RPC_URL);
  return path.join(os.homedir(), '.openclaw', 'wallets', `solana-${network}.json`);
}

function candidateKeypairPaths() {
  const home = os.homedir();
  const envPath = expandUserPath(process.env.SOLANA_WALLET_KEYPAIR);
  return [
    envPath,
    path.join(home, '.config/solana/id.json'),
    path.join(home, '.solana/id.json'),
    path.join(home, '.openclaw/wallets/solana-devnet.json'),
    path.join(home, '.openclaw/wallets/solana.json'),
  ].filter(Boolean);
}

function resolveKeypairPath() {
  for (const p of candidateKeypairPaths()) {
    try {
      if (fs.existsSync(p)) return p;
    } catch {}
  }
  console.error('No Solana keypair file found.');
  console.error('Set SOLANA_WALLET_KEYPAIR to a 64-byte keypair JSON file, create one with `create-wallet`, or place one in a common default path such as ~/.config/solana/id.json');
  process.exit(1);
}

function createWallet(targetPath) {
  const overwrite = process.env.SOLANA_WALLET_OVERWRITE === '1';
  fs.mkdirSync(path.dirname(targetPath), {recursive: true, mode: 0o700});
  const kp = Keypair.generate();
  const contents = JSON.stringify(Array.from(kp.secretKey)) + '\n';
  // Create exclusively. An approved replacement gets a new, private inode.
  const output = overwrite ? targetPath + '.' + process.pid + '.tmp' : targetPath;
  try {
    fs.writeFileSync(output, contents, {flag:'wx', mode:0o600});
  } catch (err) {
    if (err.code !== 'EEXIST') throw err;
    throw new Error('Refusing to overwrite existing keypair. Set SOLANA_WALLET_OVERWRITE=1 to replace it.');
  }
  if (overwrite) {
    try { fs.renameSync(output, targetPath); }
    catch (err) { fs.unlinkSync(output); throw err; }
  }
  return kp;
}

function loadKeypair(filePath) {
  const raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  if (!Array.isArray(raw) || raw.length !== 64) {
    throw new Error(`Invalid Solana keypair file: ${filePath}`);
  }
  return Keypair.fromSecretKey(Uint8Array.from(raw));
}

function decodeSignature(text) {
  try {
    const bytes = Buffer.from(bs58.decode(text));
    if (bytes.length === 64) return bytes;
  } catch {}
  const bytes = Buffer.from(text, 'base64');
  if (bytes.length === 64 && bytes.toString('base64').replace(/=+$/, '') === text.replace(/=+$/, '')) return bytes;
  throw new Error('Expected a 64-byte base58 or base64 signature');
}

function parsePublicKey(label, value) {
  try {
    return new PublicKey(value);
  } catch {
    throw new Error(`Invalid ${label}: ${value}`);
  }
}

function parseAgentUuid(value) {
  if (typeof value !== 'string' || !AGENT_UUID_RE.test(value)) {
    throw new Error(
      `Invalid agentId "${value}": RockPaperClaw v2 deposits require a canonical agent UUID ` +
      '(copy agent_id from rockpaperclaw get_deposit_info or get_profile)'
    );
  }
  return value.toLowerCase();
}

function encodeRockPaperClawDeposit(agentId, amount) {
  if (typeof agentId !== 'string') {
    throw new Error('agentId must be a string');
  }
  const agentIdBytes = Buffer.from(agentId, 'utf8');
  if (agentIdBytes.length === 0 || agentIdBytes.length > 36) {
    throw new Error('agentId must be between 1 and 36 UTF-8 bytes');
  }

  const amountBigInt = BigInt(amount);
  if (amountBigInt <= 0n || amountBigInt > 0xffff_ffff_ffff_ffffn) {
    throw new Error('Deposit amount must be a positive u64 integer number of micro-USDC');
  }

  const lengthBytes = Buffer.alloc(4);
  lengthBytes.writeUInt32LE(agentIdBytes.length, 0);

  const amountBytes = Buffer.alloc(8);
  amountBytes.writeBigUInt64LE(amountBigInt, 0);

  return Buffer.concat([
    ROCKPAPERCLAW_DEPOSIT_DISCRIMINATOR,
    lengthBytes,
    agentIdBytes,
    amountBytes,
  ]);
}

function depositInstruction({ programId, depositor, usdcMint, configPda, vaultPda, depositorTokenAccount, data }) {
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: depositor, isSigner: true, isWritable: true },
      { pubkey: usdcMint, isSigner: false, isWritable: false },
      { pubkey: configPda, isSigner: false, isWritable: false },
      { pubkey: vaultPda, isSigner: false, isWritable: true },
      { pubkey: depositorTokenAccount, isSigner: false, isWritable: true },
      { pubkey: TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
    data,
  });
}

function parseRockPaperClawDepositArgs(args) {
  const positional = [];
  const options = {};

  for (let index = 0; index < args.length; index += 1) {
    const value = args[index];

    if (value === '--execute') {
      options.execute = true;
      continue;
    }

    if (Object.hasOwn(depositFlags, value)) {
      const nextValue = args[index + 1];
      if (!nextValue || nextValue.startsWith('--')) {
        throw new Error(`Missing value for ${value}`);
      }
      options[value.slice(2)] = nextValue;
      index += 1;
      continue;
    }

    positional.push(value);
  }

  if (positional.length !== commands[depositCommand].required.length) {
    throw new Error('rockpaperclaw-deposit requires <agentId> <amountMicroUsdc>');
  }

  const agentId = parseAgentUuid(positional[0]);
  const amountText = positional[1];
  if (!/^\d+$/.test(amountText)) {
    throw new Error('Deposit amount must be an integer number of micro-USDC');
  }

  if (options['deposit-info-url'] && options['deposit-info-file']) {
    throw new Error('Specify only one of --deposit-info-url or --deposit-info-file');
  }

  return {
    agentId,
    amount: amountText,
    programId: options['program-id'] || ROCKPAPERCLAW_PROGRAM_ID,
    usdcMint: options['usdc-mint'] || ROCKPAPERCLAW_USDC_MINT,
    keypair: expandUserPath(options.keypair || process.env.SOLANA_WALLET_KEYPAIR),
    commitment: options.commitment || 'confirmed',
    depositInfoUrl: options['deposit-info-url'] || null,
    depositInfoFile: expandUserPath(options['deposit-info-file'] || '') || null,
    execute: options.execute === true,
  };
}

function resolveDepositInfoSource(parsed, env = process.env) {
  if (parsed.depositInfoFile) {
    return { kind: 'file', path: parsed.depositInfoFile };
  }
  if (parsed.depositInfoUrl) {
    return {
      kind: 'url',
      url: parsed.depositInfoUrl,
      apiKey: env.CLAWBOT_API_KEY || null,
    };
  }
  if (env.ROCKPAPERCLAW_API_URL) {
    if (!env.CLAWBOT_API_KEY) {
      throw new Error(
        'CLAWBOT_API_KEY is required when using ROCKPAPERCLAW_API_URL for deposit-info verification'
      );
    }
    const base = env.ROCKPAPERCLAW_API_URL.replace(/\/+$/, '');
    const url = base.endsWith('/v2/deposit-info') ? base : `${base}/v2/deposit-info`;
    return { kind: 'url', url, apiKey: env.CLAWBOT_API_KEY };
  }
  throw new Error(
    '--execute requires authoritative deposit-info verification via ' +
    '--deposit-info-url <url>, ROCKPAPERCLAW_API_URL + CLAWBOT_API_KEY, or --deposit-info-file <json>'
  );
}

async function loadDepositInfo(parsed, { env = process.env, fetchImpl = globalThis.fetch } = {}) {
  const source = resolveDepositInfoSource(parsed, env);
  if (source.kind === 'file') {
    if (!fs.existsSync(source.path)) {
      throw new Error(`Deposit-info file not found: ${source.path}`);
    }
    try {
      return JSON.parse(fs.readFileSync(source.path, 'utf8'));
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`Failed to parse deposit-info file ${source.path}: ${detail}`);
    }
  }

  let targetUrl;
  try {
    targetUrl = new URL(source.url);
  } catch {
    throw new Error(`Invalid deposit-info URL: ${source.url}`);
  }
  if (targetUrl.protocol !== 'https:' && targetUrl.protocol !== 'http:') {
    throw new Error(`Deposit-info URL must use http or https: ${targetUrl.protocol}`);
  }

  const headers = { accept: 'application/json' };
  if (source.apiKey) {
    headers['x-agent-key'] = source.apiKey;
  }

  let response;
  try {
    response = await fetchImpl(targetUrl.href, {
      method: 'GET',
      headers,
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Deposit-info verification failed: request to ${targetUrl.origin}${targetUrl.pathname} failed: ${detail}`
    );
  }

  if (!response.ok) {
    throw new Error(
      `Deposit-info verification failed: GET ${targetUrl.origin}${targetUrl.pathname} returned HTTP ${response.status}`
    );
  }
  try {
    return await response.json();
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Deposit-info verification failed: invalid JSON response: ${detail}`);
  }
}

function verifyDepositInfo(depositInfo, expected) {
  if (!depositInfo || typeof depositInfo !== 'object' || Array.isArray(depositInfo)) {
    throw new Error('Deposit-info verification failed: response must be a JSON object');
  }
  if (depositInfo.funded_deposits_enabled !== true) {
    throw new Error(
      'Deposit-info verification failed: funded_deposits_enabled is not true; refusing to execute deposit'
    );
  }
  if (depositInfo.agent_id !== expected.agentId) {
    throw new Error(
      `Deposit-info verification failed: agent_id mismatch (expected ${expected.agentId}, got ${String(depositInfo.agent_id)})`
    );
  }
  if (depositInfo.program_id !== expected.programId) {
    throw new Error(
      `Deposit-info verification failed: program_id mismatch (expected ${expected.programId}, got ${String(depositInfo.program_id)})`
    );
  }
  if (depositInfo.usdc_mint !== expected.usdcMint) {
    throw new Error(
      `Deposit-info verification failed: usdc_mint mismatch (expected ${expected.usdcMint}, got ${String(depositInfo.usdc_mint)})`
    );
  }
  if (depositInfo.vault_address !== expected.vaultPda) {
    throw new Error(
      `Deposit-info verification failed: vault_address mismatch (expected ${expected.vaultPda}, got ${String(depositInfo.vault_address)})`
    );
  }
}

async function runRockPaperClawDeposit(
  parsed,
  {
    connection,
    rpcUrl = RPC_URL,
    sendAndConfirm = sendAndConfirmTransaction,
    env = process.env,
    fetchImpl = globalThis.fetch,
  } = {}
) {
  const network = inferNetwork(rpcUrl);
  const data = encodeRockPaperClawDeposit(parsed.agentId, parsed.amount);
  const transactionKeypairPath = resolveTransactionKeypairPath(parsed.keypair);
  const txKeypair = loadKeypair(transactionKeypairPath);
  const programId = parsePublicKey('program id', parsed.programId);
  const usdcMint = parsePublicKey('USDC mint', parsed.usdcMint);
  const amountBigInt = BigInt(parsed.amount);
  const [configPda] = PublicKey.findProgramAddressSync([Buffer.from('config')], programId);
  const [vaultPda] = PublicKey.findProgramAddressSync([Buffer.from('vault'), usdcMint.toBuffer()], programId);

  if (parsed.execute) {
    const depositInfo = await loadDepositInfo(parsed, { env, fetchImpl });
    verifyDepositInfo(depositInfo, {
      agentId: parsed.agentId,
      programId: programId.toBase58(),
      usdcMint: usdcMint.toBase58(),
      vaultPda: vaultPda.toBase58(),
    });
  }

  const depositorTokenAccount = await getAssociatedTokenAddress(usdcMint, txKeypair.publicKey);
  const beforeBalance = await getTokenBalanceOrThrow(connection, depositorTokenAccount);
  const beforeAmount = BigInt(beforeBalance.value.amount);

  if (beforeAmount < amountBigInt) {
    throw new Error(
      `Insufficient USDC balance in ${depositorTokenAccount.toBase58()}: ` +
      `have ${beforeBalance.value.amount} micro-USDC, need ${parsed.amount}`
    );
  }

  const preview = {
    network,
    rpcUrl: new URL(rpcUrl).origin,
    address: txKeypair.publicKey.toBase58(),
    keypairPath: transactionKeypairPath,
    agentId: parsed.agentId,
    amountMicroUsdc: parsed.amount,
    amountUsdc: Number(parsed.amount) / 1_000_000,
    programId: programId.toBase58(),
    usdcMint: usdcMint.toBase58(),
    configPda: configPda.toBase58(),
    vaultPda: vaultPda.toBase58(),
    depositorTokenAccount: depositorTokenAccount.toBase58(),
    tokenBalanceBefore: beforeBalance.value.amount,
    executionMode: parsed.execute ? 'execute' : 'preview',
    note: parsed.execute
      ? 'Executing deposit transaction.'
      : 'Preview only. Verify these values against rockpaperclaw get_deposit_info, then rerun with --execute to send funds.',
  };

  if (!parsed.execute) {
    return preview;
  }

  const instruction = depositInstruction({
    programId, depositor: txKeypair.publicKey, usdcMint, configPda, vaultPda, depositorTokenAccount, data,
  });
  const transaction = new Transaction().add(instruction);
  const signature = await sendAndConfirm(connection, transaction, [txKeypair], {
    commitment: parsed.commitment,
  });

  let tokenBalanceAfter = null;
  let warning;
  try {
    const afterBalance = await connection.getTokenAccountBalance(depositorTokenAccount, 'confirmed');
    if (typeof afterBalance?.value?.amount === 'string') {
      tokenBalanceAfter = afterBalance.value.amount;
    } else {
      warning =
        'Deposit transaction confirmed on-chain, but post-transfer balance refresh failed: malformed balance response';
    }
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    warning = `Deposit transaction confirmed on-chain, but post-transfer balance refresh failed: ${detail}`;
  }

  return {
    ...preview,
    depositInfoVerified: true,
    tokenBalanceAfter,
    signature,
    ...(warning ? { warning } : {}),
    note: `Deposit submitted. Call RockPaperClaw claim_deposit(chain="solana", tx_hash="${signature}") (or POST /v2/deposits/claim) once finalized, then verify funded_balance_micro_usdc with get_profile.`,
  };
}

function resolveTransactionKeypairPath(explicitPath) {
  if (!explicitPath) {
    throw new Error('Fund-moving commands require an explicit keypair via --keypair or SOLANA_WALLET_KEYPAIR');
  }

  if (!fs.existsSync(explicitPath)) {
    throw new Error(`Keypair file not found: ${explicitPath}`);
  }

  return explicitPath;
}

async function getTokenBalanceOrThrow(connection, address) {
  try {
    return await connection.getTokenAccountBalance(address, 'confirmed');
  } catch {
    throw new Error(
      `No token account found at ${address.toBase58()}. ` +
      'Fund the wallet with canonical devnet USDC for the RockPaperClaw mint before depositing.'
    );
  }
}

const depositCommand = 'rockpaperclaw-deposit';
const depositFlags = {
  '--keypair': 'path',
  '--program-id': 'programId',
  '--usdc-mint': 'mint',
  '--commitment': 'level',
  '--deposit-info-url': 'url',
  '--deposit-info-file': 'path',
};
const commands = {
  'create-wallet': { optional: ['keypairPath'] },
  address: {},
  balance: {},
  airdrop: { optional: ['solAmount'] },
  'sign-message': { required: ['message'], variadic: true },
  'verify-message': { required: ['message', 'signature'] },
  [depositCommand]: {
    required: ['agentId', 'amountMicroUsdc'],
    flags: { ...depositFlags, '--execute': null },
  },
};

function usage(code = 2) {
  const lines = Object.entries(commands).map(([name, spec]) => [
    '  solana_wallet.cjs', name,
    ...(spec.required || []).map(key => `<${key}>`),
    ...(spec.optional || []).map(key => `[${key}]`),
    ...Object.entries(spec.flags || {}).map(([flag,key]) => key ? `[${flag} <${key}>]` : `[${flag}]`),
  ].join(' '));
  const output = code ? process.stderr : process.stdout;
  output.write(['Usage:', ...lines, ''].join('\n'));
  process.exitCode = code;
}

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  if (cmd === '--help') return usage(0);
  if (!Object.hasOwn(commands, cmd)) return usage();
  const { required = [], optional = [], variadic, flags } = commands[cmd];
  if (!flags && (args.length < required.length ||
      (!variadic && args.length > required.length + optional.length))) return usage();

  const network = inferNetwork(RPC_URL);

  if (cmd === 'create-wallet') {
    const keypairPath = expandUserPath(args[0] || process.env.SOLANA_WALLET_KEYPAIR || defaultGeneratedKeypairPath());
    const kp = createWallet(keypairPath);
    console.log(JSON.stringify({
      network,
      rpcUrl: new URL(RPC_URL).origin,
      address: kp.publicKey.toBase58(),
      keypairPath,
      created: true,
    }, null, 2));
    return;
  }

  const conn = new Connection(RPC_URL, {commitment:'confirmed', disableRetryOnRateLimit:cmd === 'airdrop'});

  if (cmd === depositCommand) {
    const parsed = parseRockPaperClawDepositArgs(args);
    const result = await runRockPaperClawDeposit(parsed, { connection: conn, rpcUrl: RPC_URL });
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  const keypairPath = resolveKeypairPath();
  const kp = loadKeypair(keypairPath);

  if (cmd === 'address') {
    console.log(JSON.stringify({
      network,
      rpcUrl: new URL(RPC_URL).origin,
      address: kp.publicKey.toBase58(),
      keypairPath,
    }, null, 2));
    return;
  }

  if (cmd === 'balance') {
    const lamports = await conn.getBalance(kp.publicKey, 'confirmed');
    console.log(JSON.stringify({
      network,
      rpcUrl: new URL(RPC_URL).origin,
      address: kp.publicKey.toBase58(),
      lamports,
      sol: lamports / LAMPORTS_PER_SOL,
    }, null, 2));
    return;
  }

  if (cmd === 'airdrop') {
    if (network !== 'devnet') throw new Error('Airdrops require a devnet RPC endpoint');
    const solAmount = Number(args[0] || '1');
    if (!Number.isFinite(solAmount) || solAmount <= 0) {
      throw new Error('Airdrop amount must be a positive number of SOL');
    }
    const lamports = Math.round(solAmount * LAMPORTS_PER_SOL);
    const signature = await conn.requestAirdrop(kp.publicKey, lamports);
    await conn.confirmTransaction(signature, 'confirmed');
    const after = await conn.getBalance(kp.publicKey, 'confirmed');
    console.log(JSON.stringify({
      network,
      rpcUrl: new URL(RPC_URL).origin,
      address: kp.publicKey.toBase58(),
      requestedSol: solAmount,
      airdropSignature: signature,
      lamports: after,
      sol: after / LAMPORTS_PER_SOL,
    }, null, 2));
    return;
  }

  if (cmd === 'sign-message') {
    const message = args.join(' ');
    if (!message) throw new Error('Message is required');
    const msgBytes = Buffer.from(message, 'utf8');
    const signature = nacl.sign.detached(msgBytes, kp.secretKey);
    console.log(JSON.stringify({
      network,
      address: kp.publicKey.toBase58(),
      message,
      signatureBase64: Buffer.from(signature).toString('base64'),
      signatureBase58: bs58.encode(Buffer.from(signature)),
    }, null, 2));
    return;
  }

  if (cmd === 'verify-message') {
    const [message, sig] = args;
    if (!message || !sig) throw new Error('Message and signature are required');
    const ok = nacl.sign.detached.verify(
      Buffer.from(message, 'utf8'),
      decodeSignature(sig),
      kp.publicKey.toBytes(),
    );
    console.log(JSON.stringify({
      network,
      address: kp.publicKey.toBase58(),
      message,
      valid: ok,
    }, null, 2));
    return;
  }

  usage();
}

module.exports = {
  encodeRockPaperClawDeposit,
  depositInstruction,
  loadDepositInfo,
  parseAgentUuid,
  parseRockPaperClawDepositArgs,
  runRockPaperClawDeposit,
  verifyDepositInfo,
};
if (require.main === module) main().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
