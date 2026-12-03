import crypto from 'node:crypto';

/**
 * Error thrown for cryptographic verification, authorization, or policy failures.
 */
export class SecurityError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = 'SecurityError';
    this.code = code;
  }
}

/**
 * Deterministic canonical JSON serialization (RFC 8785-style sorted keys)
 * so signatures and AAD bindings are independent of object key insertion order.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalize(value) {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throw new TypeError('Canonical JSON does not support NaN or Infinity');
    }
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? 'null' : canonicalize(item)));
    return `[${items.join(',')}]`;
  }

  if (typeof value.toJSON === 'function') {
    return canonicalize(value.toJSON());
  }

  const keys = Object.keys(value)
    .filter((k) => value[k] !== undefined)
    .sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`);
  return `{${pairs.join(',')}}`;
}

/**
 * @param {unknown} value
 * @returns {Buffer}
 */
export function canonicalBytes(value) {
  return Buffer.from(canonicalize(value), 'utf8');
}

/**
 * @param {Buffer | Uint8Array | string} data
 * @returns {Buffer}
 */
export function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

/**
 * @param {Buffer | Uint8Array | string} data
 * @returns {string}
 */
export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * @param {Buffer | Uint8Array} buf
 * @returns {string}
 */
export function toBase64Url(buf) {
  return Buffer.from(buf).toString('base64url');
}

/**
 * @param {string} str
 * @returns {Buffer}
 */
export function fromBase64Url(str) {
  if (typeof str !== 'string' || str.length === 0) {
    throw new SecurityError('INVALID_ENCODING', 'Expected non-empty base64url string');
  }
  return Buffer.from(str, 'base64url');
}
