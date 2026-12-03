import crypto from 'node:crypto';
import {
  SecurityError,
  canonicalBytes,
  fromBase64Url,
  sha256Hex,
  toBase64Url,
} from './canonical.js';
import { importCardPublicKeys, verifyAgentCard } from './identity.js';

export const GENESIS_HASH = '0'.repeat(64);

/**
 * Post-quantum signed, SHA-256 hash-chained append-only audit log for AI agent actions.
 * Any modification, deletion, or reordering of past agent actions breaks the chain
 * and/or fails ML-DSA signature verification.
 */
export class AuditLog {
  /**
   * @param {object[]} [entries=[]]
   */
  constructor(entries = []) {
    /** @type {object[]} */
    this.entries = [...entries];
  }

  /**
   * Append a new action signed by `actor`.
   *
   * @param {object} params
   * @param {import('./identity.js').AgentIdentity} params.actor
   * @param {string} params.action
   * @param {unknown} [params.details={}]
   * @returns {object}
   */
  append({ actor, action, details = {} }) {
    if (typeof action !== 'string' || action.length === 0) {
      throw new SecurityError('INVALID_ACTION', 'Audit action must be a non-empty string');
    }
    const seq = this.entries.length;
    const prevHash = seq === 0 ? GENESIS_HASH : this.entries[seq - 1].entryHash;

    const core = {
      v: 'pq-agent/audit-v1',
      seq,
      timestamp: new Date().toISOString(),
      actor: actor.did,
      action,
      details,
      prevHash,
    };
    const entryHash = sha256Hex(canonicalBytes(core));
    const unsigned = { ...core, entryHash };
    const signature = toBase64Url(actor.signBytes(canonicalBytes(unsigned)));
    const entry = { ...unsigned, signature };
    this.entries.push(entry);
    return entry;
  }

  /**
   * @returns {object[]}
   */
  toJSON() {
    return this.entries.map((e) => structuredClone(e));
  }
}

/**
 * Verify an entire audit log chain against a map/array of trusted AgentCards.
 *
 * @param {object[]} entries
 * @param {object[] | Map<string, object> | Record<string, object>} trustedCards
 * @returns {{ valid: true, count: number, headHash: string }}
 */
export function verifyAuditLog(entries, trustedCards) {
  if (!Array.isArray(entries)) {
    throw new SecurityError('INVALID_AUDIT_LOG', 'Audit log entries must be an array');
  }

  /** @type {Map<string, { signing: crypto.KeyObject }>} */
  const cardMap = new Map();
  const addCard = (card) => {
    verifyAgentCard(card);
    cardMap.set(card.did, importCardPublicKeys(card));
  };

  if (Array.isArray(trustedCards)) {
    for (const card of trustedCards) addCard(card);
  } else if (trustedCards instanceof Map) {
    for (const card of trustedCards.values()) addCard(card);
  } else if (trustedCards && typeof trustedCards === 'object') {
    for (const card of Object.values(trustedCards)) addCard(card);
  }

  let expectedPrevHash = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (!entry || entry.v !== 'pq-agent/audit-v1') {
      throw new SecurityError('INVALID_AUDIT_ENTRY', `Entry ${i} has invalid format`);
    }
    if (entry.seq !== i) {
      throw new SecurityError(
        'SEQUENCE_BROKEN',
        `Entry ${i} has out-of-order seq ${entry.seq}`,
      );
    }
    if (entry.prevHash !== expectedPrevHash) {
      throw new SecurityError(
        'CHAIN_BROKEN',
        `Entry ${i} prevHash mismatch (log tampered or truncated)`,
      );
    }

    const { signature, entryHash, ...core } = entry;
    const recomputedHash = sha256Hex(canonicalBytes(core));
    if (recomputedHash !== entryHash) {
      throw new SecurityError('HASH_MISMATCH', `Entry ${i} entryHash does not match content`);
    }

    const keys = cardMap.get(entry.actor);
    if (!keys) {
      throw new SecurityError(
        'UNTRUSTED_ACTOR',
        `Entry ${i} actor ${entry.actor} is not in trustedCards`,
      );
    }

    const unsigned = { ...core, entryHash };
    const sigOk = crypto.verify(
      null,
      canonicalBytes(unsigned),
      keys.signing,
      fromBase64Url(signature),
    );
    if (!sigOk) {
      throw new SecurityError('INVALID_SIGNATURE', `Entry ${i} ML-DSA signature failed`);
    }

    expectedPrevHash = entryHash;
  }

  return {
    valid: true,
    count: entries.length,
    headHash: expectedPrevHash,
  };
}
