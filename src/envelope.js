import crypto from 'node:crypto';
import {
  SecurityError,
  canonicalBytes,
  fromBase64Url,
  sha256,
  toBase64Url,
} from './canonical.js';
import { importCardPublicKeys, verifyAgentCard } from './identity.js';

/**
 * In-memory replay protection tracker for envelope IDs and tool call IDs.
 */
export class ReplayGuard {
  /**
   * @param {{ ttlMs?: number, maxEntries?: number }} [options]
   */
  constructor(options = {}) {
    this.ttlMs = options.ttlMs ?? 5 * 60 * 1000;
    this.maxEntries = options.maxEntries ?? 10_000;
    /** @type {Map<string, number>} */
    this.seen = new Map();
  }

  /**
   * Record an ID and throw if it has already been processed within the TTL window.
   *
   * @param {string} id
   * @param {number} [nowMs]
   */
  checkAndRecord(id, nowMs = Date.now()) {
    this.prune(nowMs);
    if (this.seen.has(id)) {
      throw new SecurityError('REPLAY_DETECTED', `Duplicate message/call ID rejected: ${id}`);
    }
    if (this.seen.size >= this.maxEntries) {
      const oldestKey = this.seen.keys().next().value;
      if (oldestKey !== undefined) this.seen.delete(oldestKey);
    }
    this.seen.set(id, nowMs + this.ttlMs);
  }

  /**
   * @param {number} [nowMs]
   */
  prune(nowMs = Date.now()) {
    for (const [key, expiresAt] of this.seen) {
      if (expiresAt <= nowMs) {
        this.seen.delete(key);
      }
    }
  }
}

/**
 * Derive a 32-byte AES-256-GCM key from hybrid (ML-KEM + X25519) shared secrets via HKDF-SHA-256.
 *
 * @param {{ ssPQ: Buffer, ssClassical: Buffer, ephPubDer: Buffer, kemCiphertext: Buffer, infoContext: string }} params
 * @returns {Buffer}
 */
export function deriveHybridKey({ ssPQ, ssClassical, ephPubDer, kemCiphertext, infoContext }) {
  const ikm = Buffer.concat([ssPQ, ssClassical]);
  const salt = sha256(Buffer.concat([ephPubDer, kemCiphertext]));
  const info = Buffer.from(infoContext, 'utf8');
  try {
    return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));
  } finally {
    ikm.fill(0);
  }
}

/**
 * Seal a payload into a hybrid post-quantum encrypted & ML-DSA signed A2A envelope.
 *
 * Security design:
 * 1. Hybrid key exchange: ML-KEM (FIPS 203) + ephemeral X25519 ECDH -> HKDF-SHA-256
 * 2. AEAD encryption: AES-256-GCM with full envelope header bound as AAD
 * 3. Encrypt-then-Sign: ML-DSA (FIPS 204) signature over header + ciphertext + authTag
 *
 * @param {object} params
 * @param {import('./identity.js').AgentIdentity} params.sender
 * @param {object} params.recipientCard
 * @param {unknown} params.payload
 * @param {number} [params.ttlMs=300000]
 * @param {Record<string, unknown>} [params.meta]
 * @returns {object}
 */
export function sealEnvelope({ sender, recipientCard, payload, ttlMs = 5 * 60 * 1000, meta }) {
  verifyAgentCard(recipientCard);
  const recipientKeys = importCardPublicKeys(recipientCard);

  const envelopeId = crypto.randomUUID();
  const now = Date.now();
  const timestamp = new Date(now).toISOString();
  const expiresAt = new Date(now + ttlMs).toISOString();

  // 1. Ephemeral X25519 key agreement
  const eph = crypto.generateKeyPairSync('x25519');
  const ephPubDer = eph.publicKey.export({ type: 'spki', format: 'der' });
  const ssClassical = crypto.diffieHellman({
    privateKey: eph.privateKey,
    publicKey: recipientKeys.ecdh,
  });

  // 2. ML-KEM encapsulation
  const { ciphertext: kemCiphertext, sharedKey: ssPQ } = crypto.encapsulate(recipientKeys.kem);

  // 3. Hybrid HKDF-SHA-256 key derivation
  const infoContext = `pq-agent/v1|a2a|${sender.did}|${recipientCard.did}|${envelopeId}`;
  const aesKey = deriveHybridKey({
    ssPQ,
    ssClassical,
    ephPubDer,
    kemCiphertext,
    infoContext,
  });
  ssPQ.fill(0);
  ssClassical.fill(0);

  // 4. AES-256-GCM encryption with canonical header AAD
  const iv = crypto.randomBytes(12);
  const header = {
    v: 'pq-agent/envelope-v1',
    id: envelopeId,
    from: sender.did,
    to: recipientCard.did,
    timestamp,
    expiresAt,
    suite: `${recipientKeys.profile.suite}|sender:${sender.profile.dsa}`,
    ephPublicKey: toBase64Url(ephPubDer),
    kemCiphertext: toBase64Url(kemCiphertext),
    iv: toBase64Url(iv),
    ...(meta !== undefined ? { meta } : {}),
  };

  let ciphertext;
  let authTag;
  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
    cipher.setAAD(canonicalBytes(header));
    const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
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

  // 5. ML-DSA Encrypt-then-Sign
  const signature = toBase64Url(sender.signBytes(canonicalBytes(body)));
  return { ...body, signature };
}

/**
 * Verify and decrypt a hybrid post-quantum A2A envelope.
 *
 * @param {object} params
 * @param {object} params.envelope
 * @param {import('./identity.js').AgentIdentity} params.recipient
 * @param {object} params.senderCard
 * @param {ReplayGuard} [params.replayGuard]
 * @param {number} [params.clockSkewMs=30000]
 * @param {number} [params.nowMs]
 * @returns {{ payload: unknown, senderDid: string, recipientDid: string, envelopeId: string, timestamp: string, meta?: Record<string, unknown>, suite: string }}
 */
export function openEnvelope({
  envelope,
  recipient,
  senderCard,
  replayGuard,
  clockSkewMs = 30_000,
  nowMs = Date.now(),
}) {
  if (!envelope || typeof envelope !== 'object' || !envelope.header) {
    throw new SecurityError('INVALID_ENVELOPE', 'Envelope is missing header');
  }

  const { header, ciphertext, authTag, signature } = envelope;
  if (header.v !== 'pq-agent/envelope-v1') {
    throw new SecurityError('UNSUPPORTED_VERSION', `Unsupported envelope version: ${header.v}`);
  }
  if (header.to !== recipient.did) {
    throw new SecurityError(
      'WRONG_RECIPIENT',
      `Envelope addressed to ${header.to}, not ${recipient.did}`,
    );
  }

  // Verify sender card and ML-DSA signature BEFORE decapsulation/decryption
  verifyAgentCard(senderCard);
  if (header.from !== senderCard.did) {
    throw new SecurityError(
      'SENDER_MISMATCH',
      `Envelope sender ${header.from} does not match provided card ${senderCard.did}`,
    );
  }
  const senderKeys = importCardPublicKeys(senderCard);
  const body = { header, ciphertext, authTag };
  const sigValid = crypto.verify(
    null,
    canonicalBytes(body),
    senderKeys.signing,
    fromBase64Url(signature),
  );
  if (!sigValid) {
    throw new SecurityError('INVALID_SIGNATURE', 'Envelope ML-DSA signature verification failed');
  }

  // Check freshness and expiration
  const issuedMs = Date.parse(header.timestamp);
  const expiresMs = Date.parse(header.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
    throw new SecurityError('INVALID_TIMESTAMP', 'Envelope timestamps are invalid');
  }
  if (issuedMs > nowMs + clockSkewMs) {
    throw new SecurityError('FUTURE_TIMESTAMP', 'Envelope timestamp is too far in the future');
  }
  if (nowMs > expiresMs + clockSkewMs) {
    throw new SecurityError('ENVELOPE_EXPIRED', 'Envelope has expired');
  }

  // Optional replay protection
  if (replayGuard) {
    replayGuard.checkAndRecord(header.id, nowMs);
  }

  // Hybrid decapsulation & key derivation
  const ephPubDer = fromBase64Url(header.ephPublicKey);
  const ephPubKey = crypto.createPublicKey({ key: ephPubDer, format: 'der', type: 'spki' });
  if (ephPubKey.asymmetricKeyType !== 'x25519') {
    throw new SecurityError('INVALID_KEY', 'Ephemeral public key is not X25519');
  }
  const kemCiphertext = fromBase64Url(header.kemCiphertext);

  const ssClassical = crypto.diffieHellman({
    privateKey: recipient.ecdh.privateKey,
    publicKey: ephPubKey,
  });
  const ssPQ = crypto.decapsulate(recipient.kem.privateKey, kemCiphertext);

  const infoContext = `pq-agent/v1|a2a|${senderCard.did}|${recipient.did}|${header.id}`;
  const aesKey = deriveHybridKey({
    ssPQ,
    ssClassical,
    ephPubDer,
    kemCiphertext,
    infoContext,
  });
  ssPQ.fill(0);
  ssClassical.fill(0);

  let plaintext;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, fromBase64Url(header.iv));
    decipher.setAAD(canonicalBytes(header));
    decipher.setAuthTag(fromBase64Url(authTag));
    plaintext = Buffer.concat([decipher.update(fromBase64Url(ciphertext)), decipher.final()]);
  } catch {
    throw new SecurityError('DECRYPTION_FAILED', 'Envelope AEAD decryption or AAD check failed');
  } finally {
    aesKey.fill(0);
  }

  return {
    payload: JSON.parse(plaintext.toString('utf8')),
    senderDid: header.from,
    recipientDid: header.to,
    envelopeId: header.id,
    timestamp: header.timestamp,
    meta: header.meta,
    suite: header.suite,
  };
}
