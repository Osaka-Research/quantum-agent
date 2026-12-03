import crypto from 'node:crypto';
import {
  SecurityError,
  canonicalBytes,
  fromBase64Url,
  sha256,
  toBase64Url,
} from './canonical.js';

/**
 * NIST Post-Quantum Cryptography security profiles.
 * Default is L3 (ML-KEM-768 + ML-DSA-65 + X25519).
 */
export const SECURITY_LEVELS = Object.freeze({
  L1: Object.freeze({
    level: 'L1',
    kem: 'ml-kem-512',
    dsa: 'ml-dsa-44',
    ecdh: 'x25519',
    suite: 'X25519-MLKEM512-AES256GCM-MLDSA44',
  }),
  L3: Object.freeze({
    level: 'L3',
    kem: 'ml-kem-768',
    dsa: 'ml-dsa-65',
    ecdh: 'x25519',
    suite: 'X25519-MLKEM768-AES256GCM-MLDSA65',
  }),
  L5: Object.freeze({
    level: 'L5',
    kem: 'ml-kem-1024',
    dsa: 'ml-dsa-87',
    ecdh: 'x25519',
    suite: 'X25519-MLKEM1024-AES256GCM-MLDSA87',
  }),
});

/**
 * Derive a deterministic `did:pq:...` identifier from an agent's public key bundle.
 *
 * @param {string} level
 * @param {{ signing: string, kem: string, ecdh: string }} publicKeys
 * @returns {string}
 */
export function deriveAgentDid(level, publicKeys) {
  const digest = sha256(
    canonicalBytes({
      v: 'pq-agent/did-v1',
      level,
      signing: publicKeys.signing,
      kem: publicKeys.kem,
      ecdh: publicKeys.ecdh,
    }),
  );
  return `did:pq:${toBase64Url(digest).slice(0, 32)}`;
}

/**
 * Parse public KeyObjects from a serialized AgentCard.
 *
 * @param {object} card
 * @returns {{ signing: crypto.KeyObject, kem: crypto.KeyObject, ecdh: crypto.KeyObject, profile: object }}
 */
export function importCardPublicKeys(card) {
  if (!card || typeof card !== 'object' || !card.publicKeys) {
    throw new SecurityError('INVALID_CARD', 'AgentCard is missing publicKeys');
  }
  const profile = SECURITY_LEVELS[card.level];
  if (!profile) {
    throw new SecurityError('UNSUPPORTED_LEVEL', `Unsupported security level: ${card.level}`);
  }

  const signing = crypto.createPublicKey({
    key: fromBase64Url(card.publicKeys.signing),
    format: 'der',
    type: 'spki',
  });
  const kem = crypto.createPublicKey({
    key: fromBase64Url(card.publicKeys.kem),
    format: 'der',
    type: 'spki',
  });
  const ecdh = crypto.createPublicKey({
    key: fromBase64Url(card.publicKeys.ecdh),
    format: 'der',
    type: 'spki',
  });

  if (signing.asymmetricKeyType !== profile.dsa) {
    throw new SecurityError(
      'KEY_TYPE_MISMATCH',
      `Expected ${profile.dsa} signing key, got ${signing.asymmetricKeyType}`,
    );
  }
  if (kem.asymmetricKeyType !== profile.kem) {
    throw new SecurityError(
      'KEY_TYPE_MISMATCH',
      `Expected ${profile.kem} KEM key, got ${kem.asymmetricKeyType}`,
    );
  }
  if (ecdh.asymmetricKeyType !== profile.ecdh) {
    throw new SecurityError(
      'KEY_TYPE_MISMATCH',
      `Expected ${profile.ecdh} ECDH key, got ${ecdh.asymmetricKeyType}`,
    );
  }

  return { signing, kem, ecdh, profile };
}

/**
 * Verify an AgentCard's DID binding and ML-DSA self-signature.
 *
 * @param {object} card
 * @returns {boolean}
 */
export function verifyAgentCard(card) {
  if (!card || typeof card !== 'object') {
    throw new SecurityError('INVALID_CARD', 'AgentCard must be an object');
  }

  const { signing } = importCardPublicKeys(card);
  const expectedDid = deriveAgentDid(card.level, card.publicKeys);
  if (card.did !== expectedDid) {
    throw new SecurityError(
      'DID_MISMATCH',
      `AgentCard DID ${card.did} does not match public keys (expected ${expectedDid})`,
    );
  }

  if (typeof card.selfSignature !== 'string') {
    throw new SecurityError('MISSING_SIGNATURE', 'AgentCard is missing selfSignature');
  }

  const { selfSignature, ...unsigned } = card;
  const sigBuf = fromBase64Url(selfSignature);
  const valid = crypto.verify(null, canonicalBytes(unsigned), signing, sigBuf);
  if (!valid) {
    throw new SecurityError('INVALID_SIGNATURE', 'AgentCard self-signature verification failed');
  }
  return true;
}

/**
 * Cryptographic identity for an AI Agent combining:
 * - ML-DSA (FIPS 204) for post-quantum digital signatures
 * - ML-KEM (FIPS 203) for post-quantum key encapsulation
 * - X25519 for classical ECDH in hybrid key exchange
 */
export class AgentIdentity {
  /**
   * @param {object} params
   */
  constructor({ name, role, capabilities, level, createdAt, signing, kem, ecdh }) {
    const profile = SECURITY_LEVELS[level];
    if (!profile) {
      throw new SecurityError('UNSUPPORTED_LEVEL', `Unsupported security level: ${level}`);
    }
    this.name = name;
    this.role = role;
    this.capabilities = [...capabilities];
    this.level = level;
    this.profile = profile;
    this.createdAt = createdAt;
    this.signing = signing;
    this.kem = kem;
    this.ecdh = ecdh;

    this.publicKeys = Object.freeze({
      signing: toBase64Url(signing.publicKey.export({ type: 'spki', format: 'der' })),
      kem: toBase64Url(kem.publicKey.export({ type: 'spki', format: 'der' })),
      ecdh: toBase64Url(ecdh.publicKey.export({ type: 'spki', format: 'der' })),
    });
    this.did = deriveAgentDid(level, this.publicKeys);
  }

  /**
   * Generate a fresh post-quantum AI agent identity.
   *
   * @param {{ name?: string, role?: string, capabilities?: string[], level?: 'L1'|'L3'|'L5' }} [options]
   * @returns {AgentIdentity}
   */
  static generate(options = {}) {
    const level = options.level ?? 'L3';
    const profile = SECURITY_LEVELS[level];
    if (!profile) {
      throw new SecurityError('UNSUPPORTED_LEVEL', `Unsupported security level: ${level}`);
    }

    const signing = crypto.generateKeyPairSync(profile.dsa);
    const kem = crypto.generateKeyPairSync(profile.kem);
    const ecdh = crypto.generateKeyPairSync(profile.ecdh);

    return new AgentIdentity({
      name: options.name ?? 'unnamed-agent',
      role: options.role ?? 'general',
      capabilities: options.capabilities ?? [],
      level,
      createdAt: new Date().toISOString(),
      signing,
      kem,
      ecdh,
    });
  }

  /**
   * Sign arbitrary bytes using this agent's ML-DSA private key.
   *
   * @param {Buffer | Uint8Array} data
   * @returns {Buffer}
   */
  signBytes(data) {
    return crypto.sign(null, data, this.signing.privateKey);
  }

  /**
   * Export a self-signed public AgentCard safe to share with peers or publish in a registry.
   *
   * @returns {object}
   */
  exportCard() {
    const unsigned = {
      v: 'pq-agent/card-v1',
      did: this.did,
      name: this.name,
      role: this.role,
      capabilities: [...this.capabilities],
      level: this.level,
      suite: this.profile.suite,
      createdAt: this.createdAt,
      publicKeys: { ...this.publicKeys },
    };
    const selfSignature = toBase64Url(this.signBytes(canonicalBytes(unsigned)));
    return { ...unsigned, selfSignature };
  }

  /**
   * Export full private key material as JSON.
   * Pass a passphrase to encrypt the private keys with scrypt + AES-256-GCM.
   *
   * @param {{ passphrase?: string }} [options]
   * @returns {object}
   */
  exportPrivateJSON(options = {}) {
    const secretPayload = {
      v: 'pq-agent/identity-v1',
      name: this.name,
      role: this.role,
      capabilities: [...this.capabilities],
      level: this.level,
      createdAt: this.createdAt,
      did: this.did,
      privateKeys: {
        signing: toBase64Url(this.signing.privateKey.export({ type: 'pkcs8', format: 'der' })),
        kem: toBase64Url(this.kem.privateKey.export({ type: 'pkcs8', format: 'der' })),
        ecdh: toBase64Url(this.ecdh.privateKey.export({ type: 'pkcs8', format: 'der' })),
      },
    };

    if (!options.passphrase) {
      return secretPayload;
    }

    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.scryptSync(options.passphrase, salt, 32, { N: 16384, r: 8, p: 1 });
    try {
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const aad = Buffer.from(`pq-agent/identity-enc-v1|${this.did}`, 'utf8');
      cipher.setAAD(aad);
      const ct = Buffer.concat([
        cipher.update(Buffer.from(JSON.stringify(secretPayload), 'utf8')),
        cipher.final(),
      ]);
      const tag = cipher.getAuthTag();
      return {
        v: 'pq-agent/identity-enc-v1',
        did: this.did,
        name: this.name,
        level: this.level,
        kdf: { alg: 'scrypt', N: 16384, r: 8, p: 1, salt: toBase64Url(salt) },
        cipher: 'aes-256-gcm',
        iv: toBase64Url(iv),
        authTag: toBase64Url(tag),
        ciphertext: toBase64Url(ct),
      };
    } finally {
      key.fill(0);
    }
  }

  /**
   * Import an AgentIdentity from JSON exported via `exportPrivateJSON`.
   *
   * @param {object} json
   * @param {{ passphrase?: string }} [options]
   * @returns {AgentIdentity}
   */
  static fromPrivateJSON(json, options = {}) {
    let data = json;
    if (json?.v === 'pq-agent/identity-enc-v1') {
      if (!options.passphrase) {
        throw new SecurityError('PASSPHRASE_REQUIRED', 'Encrypted identity requires a passphrase');
      }
      const salt = fromBase64Url(json.kdf.salt);
      const iv = fromBase64Url(json.iv);
      const tag = fromBase64Url(json.authTag);
      const ct = fromBase64Url(json.ciphertext);
      const key = crypto.scryptSync(options.passphrase, salt, 32, {
        N: json.kdf.N,
        r: json.kdf.r,
        p: json.kdf.p,
      });
      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAAD(Buffer.from(`pq-agent/identity-enc-v1|${json.did}`, 'utf8'));
        decipher.setAuthTag(tag);
        const plain = Buffer.concat([decipher.update(ct), decipher.final()]);
        data = JSON.parse(plain.toString('utf8'));
      } catch {
        throw new SecurityError('DECRYPTION_FAILED', 'Wrong passphrase or corrupted identity file');
      } finally {
        key.fill(0);
      }
    }

    if (data?.v !== 'pq-agent/identity-v1' || !data.privateKeys) {
      throw new SecurityError('INVALID_IDENTITY', 'Unrecognized identity format');
    }

    const importPair = (pkcs8B64) => {
      const privateKey = crypto.createPrivateKey({
        key: fromBase64Url(pkcs8B64),
        format: 'der',
        type: 'pkcs8',
      });
      const publicKey = crypto.createPublicKey(privateKey);
      return { privateKey, publicKey };
    };

    const identity = new AgentIdentity({
      name: data.name,
      role: data.role,
      capabilities: data.capabilities ?? [],
      level: data.level,
      createdAt: data.createdAt,
      signing: importPair(data.privateKeys.signing),
      kem: importPair(data.privateKeys.kem),
      ecdh: importPair(data.privateKeys.ecdh),
    });

    if (data.did && identity.did !== data.did) {
      throw new SecurityError('DID_MISMATCH', 'Imported private keys do not match stored DID');
    }
    return identity;
  }
}
