import crypto from 'node:crypto';
import {
  SecurityError,
  canonicalBytes,
  fromBase64Url,
  toBase64Url,
} from './canonical.js';
import { deriveHybridKey } from './envelope.js';

/**
 * Post-quantum encrypted Agent Memory Vault.
 *
 * Protects long-lived AI agent memories, conversation summaries, user context,
 * and tool secrets at rest against "Harvest Now, Decrypt Later" attacks using:
 *   ML-KEM (FIPS 203) + X25519 + HKDF-SHA-256 + AES-256-GCM + ML-DSA (FIPS 204)
 */
export class MemoryVault {
  /**
   * @param {import('./identity.js').AgentIdentity} identity
   * @param {Map<string, object>} [entries]
   */
  constructor(identity, entries = new Map()) {
    this.identity = identity;
    /** @type {Map<string, object>} */
    this.entries = entries;
  }

  /**
   * Encrypt and authenticate a memory record under a key.
   *
   * @param {string} key
   * @param {unknown} value
   * @param {Record<string, unknown>} [metadata={}]
   * @returns {object} Sealed record
   */
  put(key, value, metadata = {}) {
    if (typeof key !== 'string' || key.length === 0) {
      throw new SecurityError('INVALID_KEY', 'Memory key must be a non-empty string');
    }

    const recordId = crypto.randomUUID();
    const updatedAt = new Date().toISOString();

    const eph = crypto.generateKeyPairSync('x25519');
    const ephPubDer = eph.publicKey.export({ type: 'spki', format: 'der' });
    const ssClassical = crypto.diffieHellman({
      privateKey: eph.privateKey,
      publicKey: this.identity.ecdh.publicKey,
    });
    const { ciphertext: kemCiphertext, sharedKey: ssPQ } = crypto.encapsulate(
      this.identity.kem.publicKey,
    );

    const infoContext = `pq-agent/v1|vault|${this.identity.did}|${key}|${recordId}`;
    const aesKey = deriveHybridKey({
      ssPQ,
      ssClassical,
      ephPubDer,
      kemCiphertext,
      infoContext,
    });
    ssPQ.fill(0);
    ssClassical.fill(0);

    const iv = crypto.randomBytes(12);
    const header = {
      v: 'pq-agent/vault-entry-v1',
      recordId,
      owner: this.identity.did,
      key,
      updatedAt,
      suite: this.identity.profile.suite,
      ephPublicKey: toBase64Url(ephPubDer),
      kemCiphertext: toBase64Url(kemCiphertext),
      iv: toBase64Url(iv),
    };

    let ciphertext;
    let authTag;
    try {
      const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
      cipher.setAAD(canonicalBytes(header));
      const plaintext = Buffer.from(JSON.stringify({ value, metadata }), 'utf8');
      ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      authTag = cipher.getAuthTag();
    } finally {
      aesKey.fill(0);
    }

    const body = {
      header,
      ciphertext: toBase64Url(ciphertext),
      authTag: toBase64Url(authTag),
    };
    const signature = toBase64Url(this.identity.signBytes(canonicalBytes(body)));
    const sealed = { ...body, signature };
    this.entries.set(key, sealed);
    return sealed;
  }

  /**
   * Verify signature and decrypt a memory record.
   *
   * @param {string} key
   * @returns {{ key: string, value: unknown, metadata: Record<string, unknown>, updatedAt: string, recordId: string } | null}
   */
  get(key) {
    const sealed = this.entries.get(key);
    if (!sealed) return null;

    const { header, ciphertext, authTag, signature } = sealed;
    if (!header || header.v !== 'pq-agent/vault-entry-v1') {
      throw new SecurityError('INVALID_VAULT_ENTRY', 'Corrupted vault entry header');
    }
    if (header.owner !== this.identity.did) {
      throw new SecurityError(
        'OWNER_MISMATCH',
        `Vault entry belongs to ${header.owner}, not ${this.identity.did}`,
      );
    }
    if (header.key !== key) {
      throw new SecurityError('KEY_MISMATCH', `Vault entry key mismatch (${header.key} !== ${key})`);
    }

    // Verify ML-DSA integrity signature first
    const body = { header, ciphertext, authTag };
    const sigOk = crypto.verify(
      null,
      canonicalBytes(body),
      this.identity.signing.publicKey,
      fromBase64Url(signature),
    );
    if (!sigOk) {
      throw new SecurityError('INVALID_SIGNATURE', `Vault entry "${key}" failed ML-DSA verification`);
    }

    const ephPubDer = fromBase64Url(header.ephPublicKey);
    const ephPubKey = crypto.createPublicKey({ key: ephPubDer, format: 'der', type: 'spki' });
    const kemCiphertext = fromBase64Url(header.kemCiphertext);

    const ssClassical = crypto.diffieHellman({
      privateKey: this.identity.ecdh.privateKey,
      publicKey: ephPubKey,
    });
    const ssPQ = crypto.decapsulate(this.identity.kem.privateKey, kemCiphertext);

    const infoContext = `pq-agent/v1|vault|${this.identity.did}|${header.key}|${header.recordId}`;
    const aesKey = deriveHybridKey({
      ssPQ,
      ssClassical,
      ephPubDer,
      kemCiphertext,
      infoContext,
    });
    ssPQ.fill(0);
    ssClassical.fill(0);

    try {
      const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, fromBase64Url(header.iv));
      decipher.setAAD(canonicalBytes(header));
      decipher.setAuthTag(fromBase64Url(authTag));
      const plain = Buffer.concat([decipher.update(fromBase64Url(ciphertext)), decipher.final()]);
      const parsed = JSON.parse(plain.toString('utf8'));
      return {
        key: header.key,
        value: parsed.value,
        metadata: parsed.metadata ?? {},
        updatedAt: header.updatedAt,
        recordId: header.recordId,
      };
    } catch {
      throw new SecurityError('DECRYPTION_FAILED', `Vault entry "${key}" decryption failed`);
    } finally {
      aesKey.fill(0);
    }
  }

  /**
   * @param {string} key
   * @returns {boolean}
   */
  delete(key) {
    return this.entries.delete(key);
  }

  /**
   * List keys and envelope timestamps without decrypting values.
   *
   * @returns {Array<{ key: string, recordId: string, updatedAt: string, suite: string }>}
   */
  list() {
    return [...this.entries.values()].map((e) => ({
      key: e.header.key,
      recordId: e.header.recordId,
      updatedAt: e.header.updatedAt,
      suite: e.header.suite,
    }));
  }

  /**
   * Serialize the entire encrypted vault to a portable JSON object.
   *
   * @returns {object}
   */
  exportJSON() {
    return {
      v: 'pq-agent/vault-v1',
      owner: this.identity.did,
      suite: this.identity.profile.suite,
      entries: Object.fromEntries(this.entries),
    };
  }

  /**
   * Restore a MemoryVault from serialized JSON.
   *
   * @param {object} json
   * @param {import('./identity.js').AgentIdentity} identity
   * @returns {MemoryVault}
   */
  static fromJSON(json, identity) {
    if (!json || json.v !== 'pq-agent/vault-v1' || typeof json.entries !== 'object') {
      throw new SecurityError('INVALID_VAULT', 'Unrecognized vault JSON format');
    }
    if (json.owner !== identity.did) {
      throw new SecurityError(
        'OWNER_MISMATCH',
        `Vault owner ${json.owner} does not match identity ${identity.did}`,
      );
    }
    return new MemoryVault(identity, new Map(Object.entries(json.entries)));
  }
}
