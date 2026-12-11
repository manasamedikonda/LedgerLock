const crypto = require('crypto');
const { getAuditLogModel } = require('../models/AuditLog');

const GENESIS_HASH = '0'.repeat(64);

// Serialize audit writes in-process to prevent seq collisions under concurrent requests
let writeQueue = Promise.resolve();

/**
 * Produce deterministic JSON for hashing an audit entry.
 * Only immutable event fields + seq are included (not prevHash or hash).
 */
function canonicalEntry(entry) {
  return JSON.stringify({
    seq: entry.seq,
    actorId: entry.actorId ? String(entry.actorId) : null,
    action: entry.action,
    documentId: entry.documentId ? String(entry.documentId) : null,
    outcome: entry.outcome,
    ip: String(entry.ip || 'unknown'),
    ts: new Date(entry.ts).toISOString(),
  });
}

/**
 * Compute SHA-256(prevHash + canonicalEntryJSON).
 */
function computeHash(prevHash, entry) {
  return crypto
    .createHash('sha256')
    .update(String(prevHash) + canonicalEntry(entry))
    .digest('hex');
}

/**
 * Append exactly one tamper-evident entry to the AuditLog hash chain.
 * Uses only insert/find operations so it works with an insert+find-only Atlas DB user.
 */
function logAudit({ actorId = null, action, documentId = null, outcome, ip = 'unknown' }) {
  const task = writeQueue.then(async () => {
    const AuditLog = getAuditLogModel();
    const lastEntry = await AuditLog.findOne({}).sort({ seq: -1 }).lean();
    const seq = lastEntry ? lastEntry.seq + 1 : 1;
    const prevHash = lastEntry ? lastEntry.hash : GENESIS_HASH;
    const ts = new Date();

    const payload = {
      seq,
      actorId: actorId || null,
      action,
      documentId: documentId || null,
      outcome,
      ip: String(ip || 'unknown'),
      ts,
    };

    const hash = computeHash(prevHash, payload);

    const created = await AuditLog.create({
      ...payload,
      prevHash,
      hash,
    });

    return created;
  });

  // Keep the queue alive even if a single write fails
  writeQueue = task.catch(() => {});
  return task;
}

/**
 * Recompute the entire AuditLog hash chain from seq 1 and report the first broken link.
 */
async function verifyChain() {
  const AuditLog = getAuditLogModel();
  const entries = await AuditLog.find({}).sort({ seq: 1 }).lean();

  let expectedPrevHash = GENESIS_HASH;
  let expectedSeq = 1;

  for (const entry of entries) {
    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtSeq: expectedSeq,
        reason: `Sequence gap or mismatch: expected seq ${expectedSeq}, found seq ${entry.seq}`,
      };
    }

    if (entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtSeq: entry.seq,
        reason: `prevHash mismatch at seq ${entry.seq}`,
      };
    }

    const expectedHash = computeHash(entry.prevHash, entry);
    if (entry.hash !== expectedHash) {
      return {
        valid: false,
        totalEntries: entries.length,
        brokenAtSeq: entry.seq,
        reason: `Hash mismatch at seq ${entry.seq} (entry was tampered with)`,
      };
    }

    expectedPrevHash = entry.hash;
    expectedSeq += 1;
  }

  return {
    valid: true,
    totalEntries: entries.length,
    brokenAtSeq: null,
    reason: null,
  };
}

module.exports = {
  GENESIS_HASH,
  canonicalEntry,
  computeHash,
  logAudit,
  verifyChain,
};
