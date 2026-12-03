import crypto from 'node:crypto';
import {
  SecurityError,
  canonicalBytes,
  fromBase64Url,
  sha256Hex,
  toBase64Url,
} from './canonical.js';
import { importCardPublicKeys, verifyAgentCard } from './identity.js';

/**
 * Match a tool name against a capability pattern (exact match, `*`, or `prefix.*`).
 *
 * @param {string} toolName
 * @param {string} pattern
 * @returns {boolean}
 */
export function matchToolPattern(toolName, pattern) {
  if (pattern === '*') return true;
  if (pattern.endsWith('.*')) {
    const prefix = pattern.slice(0, -1); // includes trailing dot
    return toolName.startsWith(prefix) && toolName.length > prefix.length;
  }
  return toolName === pattern;
}

/**
 * Issue a post-quantum (ML-DSA) signed capability grant authorizing a target AI agent
 * to call a scoped set of tools for a bounded time window.
 *
 * @param {object} params
 * @param {import('./identity.js').AgentIdentity} params.issuer
 * @param {string} params.subjectDid
 * @param {string[]} params.allowedTools
 * @param {number} [params.ttlMs=600000]
 * @param {Record<string, unknown>} [params.constraints]
 * @returns {object}
 */
export function issueCapability({
  issuer,
  subjectDid,
  allowedTools,
  ttlMs = 10 * 60 * 1000,
  constraints = {},
}) {
  if (!Array.isArray(allowedTools) || allowedTools.length === 0) {
    throw new SecurityError('INVALID_CAPABILITY', 'allowedTools must be a non-empty array');
  }
  const now = Date.now();
  const unsigned = {
    v: 'pq-agent/capability-v1',
    grantId: crypto.randomUUID(),
    issuer: issuer.did,
    subject: subjectDid,
    allowedTools: [...allowedTools],
    constraints,
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ttlMs).toISOString(),
  };
  const signature = toBase64Url(issuer.signBytes(canonicalBytes(unsigned)));
  return { ...unsigned, signature };
}

/**
 * Verify a capability grant's ML-DSA signature and expiration window.
 *
 * @param {object} params
 * @param {object} params.grant
 * @param {object} params.issuerCard
 * @param {number} [params.nowMs]
 * @param {number} [params.clockSkewMs=30000]
 * @returns {boolean}
 */
export function verifyCapability({ grant, issuerCard, nowMs = Date.now(), clockSkewMs = 30_000 }) {
  if (!grant || grant.v !== 'pq-agent/capability-v1') {
    throw new SecurityError('INVALID_CAPABILITY', 'Invalid or unsupported capability grant');
  }
  verifyAgentCard(issuerCard);
  if (grant.issuer !== issuerCard.did) {
    throw new SecurityError(
      'ISSUER_MISMATCH',
      `Grant issuer ${grant.issuer} does not match card ${issuerCard.did}`,
    );
  }
  const { signature, ...unsigned } = grant;
  const issuerKeys = importCardPublicKeys(issuerCard);
  const ok = crypto.verify(
    null,
    canonicalBytes(unsigned),
    issuerKeys.signing,
    fromBase64Url(signature),
  );
  if (!ok) {
    throw new SecurityError('INVALID_SIGNATURE', 'Capability grant ML-DSA signature is invalid');
  }
  const expiresMs = Date.parse(grant.expiresAt);
  if (!Number.isFinite(expiresMs) || nowMs > expiresMs + clockSkewMs) {
    throw new SecurityError('CAPABILITY_EXPIRED', 'Capability grant has expired');
  }
  return true;
}

/**
 * Sign a tool invocation request with the calling AI agent's ML-DSA key,
 * binding the tool name, canonical argument hash, and authorizing grantId.
 *
 * @param {object} params
 * @param {import('./identity.js').AgentIdentity} params.agent
 * @param {string} params.tool
 * @param {unknown} params.args
 * @param {string} [params.grantId]
 * @returns {object}
 */
export function signToolCall({ agent, tool, args = {}, grantId = null }) {
  if (typeof tool !== 'string' || tool.length === 0) {
    throw new SecurityError('INVALID_TOOL', 'Tool name must be a non-empty string');
  }
  const unsigned = {
    v: 'pq-agent/tool-call-v1',
    callId: crypto.randomUUID(),
    agent: agent.did,
    tool,
    args,
    argsHash: sha256Hex(canonicalBytes(args)),
    grantId,
    timestamp: new Date().toISOString(),
  };
  const signature = toBase64Url(agent.signBytes(canonicalBytes(unsigned)));
  return { ...unsigned, signature };
}

/**
 * Verify a signed tool call AND (optionally) its authorizing capability grant.
 * Prevents prompt-injected agents or MITM attackers from invoking unauthorized tools
 * or tampering with tool arguments in transit.
 *
 * @param {object} params
 * @param {object} params.toolCall
 * @param {object} params.agentCard
 * @param {object} [params.grant]
 * @param {object} [params.issuerCard]
 * @param {import('./envelope.js').ReplayGuard} [params.replayGuard]
 * @param {number} [params.maxAgeMs=300000]
 * @param {number} [params.nowMs]
 * @returns {{ valid: true, callId: string, agent: string, tool: string, args: unknown, grantId: string | null, issuer: string | null }}
 */
export function verifyToolExecution({
  toolCall,
  agentCard,
  grant,
  issuerCard,
  replayGuard,
  maxAgeMs = 5 * 60 * 1000,
  nowMs = Date.now(),
}) {
  if (!toolCall || toolCall.v !== 'pq-agent/tool-call-v1') {
    throw new SecurityError('INVALID_TOOL_CALL', 'Invalid or unsupported tool call');
  }
  verifyAgentCard(agentCard);
  if (toolCall.agent !== agentCard.did) {
    throw new SecurityError(
      'AGENT_MISMATCH',
      `Tool call agent ${toolCall.agent} does not match card ${agentCard.did}`,
    );
  }

  // Verify argument integrity hash
  const computedArgsHash = sha256Hex(canonicalBytes(toolCall.args));
  if (computedArgsHash !== toolCall.argsHash) {
    throw new SecurityError('ARGS_TAMPERED', 'Tool call arguments do not match argsHash');
  }

  // Verify agent ML-DSA signature
  const { signature, ...unsigned } = toolCall;
  const agentKeys = importCardPublicKeys(agentCard);
  const sigOk = crypto.verify(
    null,
    canonicalBytes(unsigned),
    agentKeys.signing,
    fromBase64Url(signature),
  );
  if (!sigOk) {
    throw new SecurityError('INVALID_SIGNATURE', 'Tool call ML-DSA signature verification failed');
  }

  // Freshness check
  const callTime = Date.parse(toolCall.timestamp);
  if (!Number.isFinite(callTime) || Math.abs(nowMs - callTime) > maxAgeMs) {
    throw new SecurityError('TOOL_CALL_EXPIRED', 'Tool call timestamp is outside allowed window');
  }

  // Replay protection
  if (replayGuard) {
    replayGuard.checkAndRecord(toolCall.callId, nowMs);
  }

  // Capability grant enforcement (if provided)
  let issuer = null;
  if (grant) {
    if (!issuerCard) {
      throw new SecurityError('MISSING_ISSUER_CARD', 'issuerCard is required when verifying a grant');
    }
    verifyCapability({ grant, issuerCard, nowMs });
    if (grant.subject !== agentCard.did) {
      throw new SecurityError(
        'GRANT_SUBJECT_MISMATCH',
        `Grant subject ${grant.subject} does not match calling agent ${agentCard.did}`,
      );
    }
    if (toolCall.grantId !== grant.grantId) {
      throw new SecurityError(
        'GRANT_ID_MISMATCH',
        `Tool call grantId ${toolCall.grantId} does not match grant ${grant.grantId}`,
      );
    }
    const allowed = grant.allowedTools.some((pattern) => matchToolPattern(toolCall.tool, pattern));
    if (!allowed) {
      throw new SecurityError(
        'TOOL_NOT_AUTHORIZED',
        `Tool "${toolCall.tool}" is not permitted by capability grant [${grant.allowedTools.join(', ')}]`,
      );
    }
    issuer = grant.issuer;
  }

  return {
    valid: true,
    callId: toolCall.callId,
    agent: toolCall.agent,
    tool: toolCall.tool,
    args: toolCall.args,
    grantId: toolCall.grantId ?? null,
    issuer,
  };
}
