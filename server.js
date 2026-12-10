const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { URL } = require("url");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const DATA_FILE = path.join(__dirname, "bitcent_node_state.json");

const CENT_PER_BCT = 100_000_000n;
const MAX_SUPPLY_BCT = 2_100_000n;
const MAX_SUPPLY_CENTS = MAX_SUPPLY_BCT * CENT_PER_BCT;
const INITIAL_REWARD_CENTS = 10n * CENT_PER_BCT;
const HALVING_INTERVAL = 2100n;
const MIN_FEE_CENTS = 1n;
const MAX_FEE_CENTS = 210n;
const BASE_DIFFICULTY = 16;
const MAX_DIFFICULTY = 64;
const MAX_TARGET_256 = (1n << 256n) - 1n;

function sha256Buf(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

function dsha256Hex(input) {
  const raw = Buffer.isBuffer(input) ? input : Buffer.from(String(input), "utf8");
  return sha256Buf(sha256Buf(raw)).toString("hex");
}

function getTargetForDifficulty(difficultyVal) {
  const safeDiff = Math.min(250, Math.max(1, Number(difficultyVal) || BASE_DIFFICULTY));
  return MAX_TARGET_256 >> BigInt(safeDiff);
}

function calculateBlockRewardCents(blockHeight, currentMintedCents) {
  const h = BigInt(blockHeight);
  if (h <= 0n || currentMintedCents >= MAX_SUPPLY_CENTS) return 0n;
  const halvings = h / HALVING_INTERVAL;
  const shift = halvings >= 64n ? 64n : halvings;
  const scheduled = INITIAL_REWARD_CENTS >> shift;
  const capLeft = MAX_SUPPLY_CENTS - currentMintedCents;
  return scheduled < capLeft ? scheduled : capLeft;
}

function buildPowHeaderPrefix(blk) {
  const blkDiff = typeof blk.difficulty === "number" ? blk.difficulty : BASE_DIFFICULTY;
  return JSON.stringify({
    chain_id: "BITCENT-210K-V2",
    symbol: "BCT",
    index: blk.index,
    prevHash: blk.prevHash,
    timestamp: blk.timestamp,
    difficulty: blkDiff,
    activeMiners: Number(blk.activeMiners || 1),
    miner: blk.miner,
    rewardCents: String(blk.rewardCents ?? "0"),
    feesCents: String(blk.feesCents ?? "0"),
    tx: blk.tx || null
  });
}

function hashBlockCandidate(blk) {
  return dsha256Hex(`${buildPowHeaderPrefix(blk)}|${Number(blk.nonce || 0)}`);
}

function makeGenesisBlock() {
  const g = {
    index: 0,
    prevHash: "0".repeat(64),
    timestamp: 1735689600,
    difficulty: BASE_DIFFICULTY,
    activeMiners: 1,
    nonce: 0,
    miner: "GENESIS",
    rewardCents: "0",
    feesCents: "0",
    tx: null
  };
  g.hash = hashBlockCandidate(g);
  return g;
}

function verifyPowTargetForBlock(blk) {
  if (!blk || typeof blk !== "object") return false;
  if (!/^[0-9a-f]{64}$/i.test(String(blk.hash || ""))) return false;
  const computed = hashBlockCandidate(blk);
  if (computed !== String(blk.hash).toLowerCase()) return false;
  const blkDiff = typeof blk.difficulty === "number" ? blk.difficulty : BASE_DIFFICULTY;
  const target = getTargetForDifficulty(blkDiff);
  return BigInt("0x" + computed) <= target;
}

function canonicalTxMessage(txObj) {
  return JSON.stringify({
    from: String(txObj.from || "").trim().toLowerCase(),
    to: String(txObj.to || "").trim().toLowerCase(),
    amountCents: String(txObj.amountCents || "0"),
    feeCents: String(txObj.feeCents || "0"),
    txNonce: String(txObj.txNonce || ""),
    timestamp: Number(txObj.timestamp || 0)
  });
}

function verifyTransactionSignature(txPayload) {
  if (!txPayload || typeof txPayload !== "object") return false;
  if (!txPayload.signatureHex || !txPayload.senderPubKeyHex) return false;
  try {
    const pubKey = crypto.createPublicKey({
      key: Buffer.from(String(txPayload.senderPubKeyHex), "hex"),
      format: "der",
      type: "spki"
    });
    const sigBuf = Buffer.from(String(txPayload.signatureHex), "hex");
    return crypto.verify(
      "sha256",
      Buffer.from(canonicalTxMessage(txPayload), "utf8"),
      pubKey,
      sigBuf
    );
  } catch (_) {
    return false;
  }
}

function auditChainBalancesAndReplay(chainArr) {
  const balances = new Map();
  let mintedTotal = 0n;

  const addBal = (addr, delta) => {
    if (!addr) return;
    const key = String(addr).trim().toLowerCase();
    const curr = balances.get(key) || 0n;
    balances.set(key, curr + delta);
  };

  for (let i = 1; i < chainArr.length; i++) {
    const b = chainArr[i];
    if (!b || typeof b !== "object") {
      return { ok: false, badIndex: i, reason: "malformed_block", balances };
    }

    const rew = BigInt(b.rewardCents || "0");
    const fee = BigInt(b.feesCents || "0");
    const expectedRew = calculateBlockRewardCents(i, mintedTotal);

    if (rew < 0n || rew > expectedRew) {
      return { ok: false, badIndex: i, reason: "invalid_block_reward", balances };
    }

    mintedTotal += rew;
    if (mintedTotal > MAX_SUPPLY_CENTS) {
      return { ok: false, badIndex: i, reason: "supply_cap_exceeded", balances };
    }

    const miner = String(b.miner || "").trim().toLowerCase();
    const hasTx = Boolean(b.tx && typeof b.tx === "object");

    if (hasTx) {
      const txFrom = String(b.tx.from || "").trim().toLowerCase();
      const txTo = String(b.tx.to || "").trim().toLowerCase();
      const amt = BigInt(b.tx.amountCents || "0");
      const txFee = BigInt(b.tx.feeCents || "0");

      if (!txFrom || !txTo || txFrom === txTo || amt < 1n || txFee < MIN_FEE_CENTS || txFee > MAX_FEE_CENTS) {
        return { ok: false, badIndex: i, reason: "invalid_tx_fields", balances };
      }
      if (fee !== txFee) {
        return { ok: false, badIndex: i, reason: "fee_mismatch", balances };
      }

      const senderCurr = balances.get(txFrom) || 0n;
      const totalSpend = amt + txFee;
      if (senderCurr < totalSpend) {
        return { ok: false, badIndex: i, reason: "overspend_at_block_" + i, balances };
      }

      balances.set(txFrom, senderCurr - totalSpend);
      addBal(txTo, amt);
      if (miner && miner !== "genesis") {
        addBal(miner, rew + txFee);
      }
    } else {
      if (fee !== 0n) {
        return { ok: false, badIndex: i, reason: "unexpected_fee_without_tx", balances };
      }
      if (miner && miner !== "genesis") {
        addBal(miner, rew);
      }
    }
  }

  return { ok: true, badIndex: -1, reason: "ok", balances };
}

function verifyChainIntegrityStrict(chainArr) {
  if (!Array.isArray(chainArr) || chainArr.length === 0) {
    return { valid: false, badIndex: 0, reason: "empty_chain" };
  }

  const expectedGenesis = makeGenesisBlock();
  const g = chainArr[0];
  if (
    !g ||
    g.index !== 0 ||
    g.prevHash !== expectedGenesis.prevHash ||
    String(g.hash || "").toLowerCase() !== expectedGenesis.hash
  ) {
    return { valid: false, badIndex: 0, reason: "invalid_genesis" };
  }

  const seenTxIds = new Set();
  for (let i = 1; i < chainArr.length; i++) {
    const curr = chainArr[i];
    const prev = chainArr[i - 1];
    if (!curr || curr.index !== i || curr.prevHash !== prev.hash) {
      return { valid: false, badIndex: i, reason: "broken_link" };
    }
    if (!verifyPowTargetForBlock(curr)) {
      return { valid: false, badIndex: i, reason: "invalid_pow_hash" };
    }
    if (curr.tx && typeof curr.tx === "object") {
      const txId = String(curr.tx.txId || "");
      if (txId) {
        if (seenTxIds.has(txId)) {
          return { valid: false, badIndex: i, reason: "duplicate_tx" };
        }
        seenTxIds.add(txId);
      }
      if (!verifyTransactionSignature(curr.tx)) {
        return { valid: false, badIndex: i, reason: "invalid_tx_signature" };
      }
    }
  }

  const ledgerCheck = auditChainBalancesAndReplay(chainArr);
  if (!ledgerCheck.ok) {
    return { valid: false, badIndex: ledgerCheck.badIndex, reason: ledgerCheck.reason };
  }

  return { valid: true, badIndex: -1, reason: "ok" };
}

const nodeState = {
  chain: [makeGenesisBlock()],
  mempool: [],
  heartbeats: {}
};

function pruneExpiredHeartbeats() {
  const nowSec = Math.floor(Date.now() / 1000);
  for (const [addr, info] of Object.entries(nodeState.heartbeats)) {
    if (!info || nowSec - Number(info.ts || 0) > 15) {
      delete nodeState.heartbeats[addr];
    }
  }
}

function getActiveMinersCount() {
  pruneExpiredHeartbeats();
  let count = 0;
  for (const info of Object.values(nodeState.heartbeats)) {
    if (info && info.active) count += 1;
  }
  return Math.max(1, count);
}

function getNextDifficulty() {
  const activeMiners = getActiveMinersCount();
  const boost = activeMiners > 1
    ? (activeMiners - 1) * 2 + Math.floor(Math.log2(activeMiners))
    : 0;
  return Math.min(MAX_DIFFICULTY, Math.max(BASE_DIFFICULTY, BASE_DIFFICULTY + boost));
}

function pruneMempoolAgainstChain() {
  const confirmed = new Set();
  for (let i = 1; i < nodeState.chain.length; i++) {
    const tx = nodeState.chain[i] && nodeState.chain[i].tx;
    if (tx && tx.txId) confirmed.add(String(tx.txId));
  }
  nodeState.mempool = nodeState.mempool.filter((tx) => tx && tx.txId && !confirmed.has(String(tx.txId)));
}

function saveNodeState() {
  try {
    fs.writeFileSync(
      DATA_FILE,
      JSON.stringify({
        chain: nodeState.chain,
        mempool: nodeState.mempool
      }, null, 2),
      "utf8"
    );
  } catch (err) {
    console.error("Failed to persist node state:", err.message);
  }
}

function loadNodeState() {
  try {
    if (!fs.existsSync(DATA_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    if (raw && Array.isArray(raw.chain) && raw.chain.length > 0) {
      const check = verifyChainIntegrityStrict(raw.chain);
      if (check.valid) {
        nodeState.chain = raw.chain;
      }
    }
    if (raw && Array.isArray(raw.mempool)) {
      nodeState.mempool = raw.mempool.filter((tx) => verifyTransactionSignature(tx));
    }
    pruneMempoolAgainstChain();
  } catch (err) {
    console.error("Failed to load node state:", err.message);
  }
}

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type"
  });
  res.end(JSON.stringify(payload));
}

function parseJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk.toString("utf8");
      if (body.length > 5 * 1024 * 1024) {
        reject(new Error("Payload too large"));
      }
    });
    req.on("end", () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (_) {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function serveStaticIndexIfPresent(res) {
  const indexPath = path.join(__dirname, "index.html");
  if (!fs.existsSync(indexPath)) {
    sendJson(res, 200, {
      ok: true,
      service: "Bitcent (BCT) Consensus Node",
      height: Math.max(0, nodeState.chain.length - 1),
      activeMiners: getActiveMinersCount(),
      nextDifficulty: getNextDifficulty(),
      mempoolCount: nodeState.mempool.length
    });
    return;
  }
  const html = fs.readFileSync(indexPath, "utf8");
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(html);
}

loadNodeState();

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    });
    res.end();
    return;
  }

  const parsedUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const pathname = parsedUrl.pathname;

  try {
    if (req.method === "GET" && pathname === "/") {
      serveStaticIndexIfPresent(res);
      return;
    }

    if (req.method === "GET" && (pathname === "/api/chain" || pathname === "/chain")) {
      pruneMempoolAgainstChain();
      sendJson(res, 200, {
        ok: true,
        chain: nodeState.chain,
        mempool: nodeState.mempool,
        activeMiners: getActiveMinersCount(),
        nextDifficulty: getNextDifficulty()
      });
      return;
    }

    if (req.method === "POST" && pathname === "/api/heartbeat") {
      const data = await parseJsonBody(req);
      const addr = String(data.address || "").trim().toLowerCase();
      if (addr) {
        nodeState.heartbeats[addr] = {
          active: Boolean(data.active),
          ts: Math.floor(Date.now() / 1000)
        };
      }
      sendJson(res, 200, {
        ok: true,
        activeMiners: getActiveMinersCount(),
        nextDifficulty: getNextDifficulty()
      });
      return;
    }

    if (req.method === "POST" && (pathname === "/api/tx" || pathname === "/tx")) {
      const data = await parseJsonBody(req);
      const tx = data && data.tx ? data.tx : data;
      if (!verifyTransactionSignature(tx)) {
        sendJson(res, 400, { ok: false, error: "Invalid transaction signature" });
        return;
      }
      const txFrom = String(tx.from || "").trim().toLowerCase();
      const txTo = String(tx.to || "").trim().toLowerCase();
      const amt = BigInt(tx.amountCents || "0");
      const fee = BigInt(tx.feeCents || "0");
      if (!txFrom || !txTo || txFrom === txTo || amt < 1n || fee < MIN_FEE_CENTS || fee > MAX_FEE_CENTS) {
        sendJson(res, 400, { ok: false, error: "Invalid transaction fields" });
        return;
      }
      const ledger = auditChainBalancesAndReplay(nodeState.chain);
      const senderBal = ledger.balances.get(txFrom) || 0n;
      if (senderBal < amt + fee) {
        sendJson(res, 400, { ok: false, error: "Insufficient balance" });
        return;
      }
      pruneMempoolAgainstChain();
      if (!nodeState.mempool.some((m) => String(m.txId) === String(tx.txId))) {
        nodeState.mempool.push(tx);
        saveNodeState();
      }
      sendJson(res, 200, { ok: true, txId: tx.txId, mempoolSize: nodeState.mempool.length });
      return;
    }

    if (req.method === "POST" && pathname === "/api/block") {
      const data = await parseJsonBody(req);
      const blk = data && data.block ? data.block : data;
      if (!blk || typeof blk.index !== "number") {
        sendJson(res, 400, { ok: false, error: "Invalid block payload" });
        return;
      }
      if (blk.index < nodeState.chain.length) {
        sendJson(res, 409, { ok: false, error: "Block index already exists", height: nodeState.chain.length - 1 });
        return;
      }
      if (blk.index !== nodeState.chain.length) {
        sendJson(res, 409, { ok: false, error: "Non-sequential block index", expectedIndex: nodeState.chain.length });
        return;
      }
      const candidateChain = nodeState.chain.concat([blk]);
      const check = verifyChainIntegrityStrict(candidateChain);
      if (!check.valid) {
        sendJson(res, 400, { ok: false, error: `Block rejected: ${check.reason}`, badIndex: check.badIndex });
        return;
      }
      nodeState.chain = candidateChain;
      pruneMempoolAgainstChain();
      saveNodeState();
      sendJson(res, 200, {
        ok: true,
        height: nodeState.chain.length - 1,
        hash: blk.hash,
        nextDifficulty: getNextDifficulty()
      });
      return;
    }

    if (req.method === "POST" && pathname === "/mine") {
      const data = await parseJsonBody(req);
      if (data && data.block && typeof data.block.index === "number") {
        const blk = data.block;
        if (blk.index !== nodeState.chain.length) {
          sendJson(res, 409, { ok: false, error: "Chain height conflict", expectedIndex: nodeState.chain.length });
          return;
        }
        const candidateChain = nodeState.chain.concat([blk]);
        const check = verifyChainIntegrityStrict(candidateChain);
        if (!check.valid) {
          sendJson(res, 400, { ok: false, error: `Invalid block: ${check.reason}` });
          return;
        }
        nodeState.chain = candidateChain;
        pruneMempoolAgainstChain();
        saveNodeState();
        sendJson(res, 200, { ok: true, block: blk, height: nodeState.chain.length - 1 });
        return;
      }

      const prev = nodeState.chain[nodeState.chain.length - 1];
      const nextIndex = prev.index + 1;
      const ledger = auditChainBalancesAndReplay(nodeState.chain);
      let minted = 0n;
      for (let i = 1; i < nodeState.chain.length; i++) {
        minted += BigInt(nodeState.chain[i].rewardCents || "0");
      }
      const rewardCents = calculateBlockRewardCents(nextIndex, minted);
      pruneMempoolAgainstChain();
      let selectedTx = null;
      if (nodeState.mempool.length > 0) {
        const candTx = nodeState.mempool[0];
        const sBal = ledger.balances.get(String(candTx.from || "").toLowerCase()) || 0n;
        const need = BigInt(candTx.amountCents || "0") + BigInt(candTx.feeCents || "0");
        if (verifyTransactionSignature(candTx) && sBal >= need) {
          selectedTx = candTx;
        }
      }
      const feesCents = selectedTx ? BigInt(selectedTx.feeCents || "0") : 0n;
      const ts = Math.floor(Date.now() / 1000);
      const difficulty = getNextDifficulty();
      const activeMiners = getActiveMinersCount();
      const minerAddr = String(data.miner || "").trim();
      if (!minerAddr) {
        sendJson(res, 400, { ok: false, error: "Miner address required" });
        return;
      }

      const blk = {
        index: nextIndex,
        prevHash: prev.hash,
        timestamp: ts,
        difficulty,
        lockedDifficulty: difficulty,
        activeMiners,
        nonce: 0,
        miner: minerAddr,
        rewardCents: rewardCents.toString(),
        feesCents: feesCents.toString(),
        tx: selectedTx
      };

      const target = getTargetForDifficulty(difficulty);
      let nonce = Number(data.nonce || 0);
      while (true) {
        blk.nonce = nonce;
        const h = hashBlockCandidate(blk);
        if (BigInt("0x" + h) <= target) {
          blk.hash = h;
          break;
        }
        nonce += 1;
      }

      nodeState.chain.push(blk);
      pruneMempoolAgainstChain();
      saveNodeState();
      sendJson(res, 200, { ok: true, block: blk, height: nodeState.chain.length - 1 });
      return;
    }

    if (req.method === "POST" && (pathname === "/api/sync-seed" || pathname === "/sync")) {
      const data = await parseJsonBody(req);
      const incomingChain = Array.isArray(data.chain) ? data.chain : [];
      if (incomingChain.length > nodeState.chain.length) {
        const check = verifyChainIntegrityStrict(incomingChain);
        if (check.valid) {
          nodeState.chain = incomingChain;
          pruneMempoolAgainstChain();
          saveNodeState();
        }
      }
      sendJson(res, 200, { ok: true, height: nodeState.chain.length - 1 });
      return;
    }

    sendJson(res, 404, { ok: false, error: "Not found" });
  } catch (err) {
    sendJson(res, 500, { ok: false, error: err.message || "Internal server error" });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Bitcent (BCT) Consensus Node listening on http://${HOST}:${PORT}`);
});
