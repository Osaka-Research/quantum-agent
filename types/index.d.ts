export type SecurityLevel = 'L1' | 'L3' | 'L5';

export interface SecurityProfile {
  readonly level: SecurityLevel;
  readonly kem: 'ml-kem-512' | 'ml-kem-768' | 'ml-kem-1024';
  readonly dsa: 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87';
  readonly ecdh: 'x25519';
  readonly suite: string;
}

export const SECURITY_LEVELS: Readonly<Record<SecurityLevel, SecurityProfile>>;

export class SecurityError extends Error {
  readonly code: string;
  constructor(code: string, message: string);
}

export interface AgentCard {
  v: 'pq-agent/card-v1';
  did: string;
  name: string;
  role: string;
  capabilities: string[];
  level: SecurityLevel;
  suite: string;
  createdAt: string;
  publicKeys: {
    signing: string;
    kem: string;
    ecdh: string;
  };
  selfSignature: string;
}

export class AgentIdentity {
  readonly did: string;
  readonly name: string;
  readonly role: string;
  readonly capabilities: string[];
  readonly level: SecurityLevel;
  readonly profile: SecurityProfile;
  readonly createdAt: string;
  readonly publicKeys: Readonly<{ signing: string; kem: string; ecdh: string }>;

  static generate(options?: {
    name?: string;
    role?: string;
    capabilities?: string[];
    level?: SecurityLevel;
  }): AgentIdentity;

  static fromPrivateJSON(json: Record<string, unknown>, options?: { passphrase?: string }): AgentIdentity;

  signBytes(data: Buffer | Uint8Array): Buffer;
  exportCard(): AgentCard;
  exportPrivateJSON(options?: { passphrase?: string }): Record<string, unknown>;
}

export function deriveAgentDid(
  level: SecurityLevel,
  publicKeys: { signing: string; kem: string; ecdh: string },
): string;

export function verifyAgentCard(card: AgentCard): boolean;

export class ReplayGuard {
  constructor(options?: { ttlMs?: number; maxEntries?: number });
  checkAndRecord(id: string, nowMs?: number): void;
  prune(nowMs?: number): void;
}

export interface PQEnvelope {
  header: {
    v: 'pq-agent/envelope-v1';
    id: string;
    from: string;
    to: string;
    timestamp: string;
    expiresAt: string;
    suite: string;
    ephPublicKey: string;
    kemCiphertext: string;
    iv: string;
    meta?: Record<string, unknown>;
  };
  ciphertext: string;
  authTag: string;
  signature: string;
}

export function sealEnvelope(params: {
  sender: AgentIdentity;
  recipientCard: AgentCard;
  payload: unknown;
  ttlMs?: number;
  meta?: Record<string, unknown>;
}): PQEnvelope;

export function openEnvelope<T = unknown>(params: {
  envelope: PQEnvelope;
  recipient: AgentIdentity;
  senderCard: AgentCard;
  replayGuard?: ReplayGuard;
  clockSkewMs?: number;
  nowMs?: number;
}): {
  payload: T;
  senderDid: string;
  recipientDid: string;
  envelopeId: string;
  timestamp: string;
  meta?: Record<string, unknown>;
  suite: string;
};

export interface CapabilityGrant {
  v: 'pq-agent/capability-v1';
  grantId: string;
  issuer: string;
  subject: string;
  allowedTools: string[];
  constraints: Record<string, unknown>;
  issuedAt: string;
  expiresAt: string;
  signature: string;
}

export interface SignedToolCall {
  v: 'pq-agent/tool-call-v1';
  callId: string;
  agent: string;
  tool: string;
  args: unknown;
  argsHash: string;
  grantId: string | null;
  timestamp: string;
  signature: string;
}

export function matchToolPattern(toolName: string, pattern: string): boolean;

export function issueCapability(params: {
  issuer: AgentIdentity;
  subjectDid: string;
  allowedTools: string[];
  ttlMs?: number;
  constraints?: Record<string, unknown>;
}): CapabilityGrant;

export function verifyCapability(params: {
  grant: CapabilityGrant;
  issuerCard: AgentCard;
  nowMs?: number;
  clockSkewMs?: number;
}): boolean;

export function signToolCall(params: {
  agent: AgentIdentity;
  tool: string;
  args?: unknown;
  grantId?: string | null;
}): SignedToolCall;

export function verifyToolExecution(params: {
  toolCall: SignedToolCall;
  agentCard: AgentCard;
  grant?: CapabilityGrant;
  issuerCard?: AgentCard;
  replayGuard?: ReplayGuard;
  maxAgeMs?: number;
  nowMs?: number;
}): {
  valid: true;
  callId: string;
  agent: string;
  tool: string;
  args: unknown;
  grantId: string | null;
  issuer: string | null;
};

export class MemoryVault {
  constructor(identity: AgentIdentity);
  put(key: string, value: unknown, metadata?: Record<string, unknown>): Record<string, unknown>;
  get<T = unknown>(
    key: string,
  ): {
    key: string;
    value: T;
    metadata: Record<string, unknown>;
    updatedAt: string;
    recordId: string;
  } | null;
  delete(key: string): boolean;
  list(): Array<{ key: string; recordId: string; updatedAt: string; suite: string }>;
  exportJSON(): Record<string, unknown>;
  static fromJSON(json: Record<string, unknown>, identity: AgentIdentity): MemoryVault;
}

export const GENESIS_HASH: string;

export interface AuditEntry {
  v: 'pq-agent/audit-v1';
  seq: number;
  timestamp: string;
  actor: string;
  action: string;
  details: unknown;
  prevHash: string;
  entryHash: string;
  signature: string;
}

export class AuditLog {
  constructor(entries?: AuditEntry[]);
  append(params: { actor: AgentIdentity; action: string; details?: unknown }): AuditEntry;
  toJSON(): AuditEntry[];
}

export function verifyAuditLog(
  entries: AuditEntry[],
  trustedCards: AgentCard[] | Map<string, AgentCard> | Record<string, AgentCard>,
): { valid: true; count: number; headHash: string };

export function canonicalize(value: unknown): string;
export function canonicalBytes(value: unknown): Buffer;
export function sha256(data: Buffer | Uint8Array | string): Buffer;
export function sha256Hex(data: Buffer | Uint8Array | string): string;
export function toBase64Url(buf: Buffer | Uint8Array): string;
export function fromBase64Url(str: string): Buffer;
