# pq-agent

**Zero-dependency Post-Quantum Cryptography SDK & CLI for AI Agents.**

Built directly on Node.js 24's native OpenSSL 3.5+ NIST Post-Quantum Cryptography primitives — **ML-KEM (FIPS 203)** and **ML-DSA (FIPS 204)** — combined with classical **X25519** in a hybrid defense-in-depth architecture.

## Why Post-Quantum Security for AI Agents?

Autonomous AI agents exchange sensitive context, invoke privileged tools, and persist long-lived memories. Classic RSA/ECDH channels are vulnerable to **"Harvest Now, Decrypt Later"** attacks, while unsigned tool invocations leave multi-agent pipelines exposed to impersonation and prompt-injection privilege escalation.

`pq-agent` gives AI agents five composable primitives out of the box:

1. **Post-Quantum Agent Identity (`did:pq:...`) & Self-Signed Agent Cards**
   - Cryptographic DID derived from the agent's `ML-DSA` + `ML-KEM` + `X25519` public keys.
   - Supports NIST security levels `L1` (`ML-KEM-512` / `ML-DSA-44`), `L3` (`ML-KEM-768` / `ML-DSA-65`, default), and `L5` (`ML-KEM-1024` / `ML-DSA-87`).
   - Passphrase-encrypted private key export (`scrypt` + `AES-256-GCM`).
2. **Hybrid Agent-to-Agent (A2A) Encrypted Envelopes**
   - Combines ephemeral **X25519** + **ML-KEM** via **HKDF-SHA-256** (domain-separated by sender DID, recipient DID, and envelope ID).
   - **AES-256-GCM** with canonical header AAD binding + **ML-DSA Encrypt-then-Sign** + built-in **ReplayGuard**.
3. **PQ-Signed Capability Grants & Tool-Call Authorization**
   - Orchestrator agents issue time-bounded, ML-DSA signed tool scopes (`['fs.read', 'search.*']`).
   - Worker agents sign every tool call + canonical argument hash; tool runners block unauthorized or tampered calls (e.g., prompt-injected `shell.exec`).
4. **Quantum-Safe Agent Memory Vault**
   - Encrypts and authenticates long-lived agent memories and secrets at rest using per-record hybrid ML-KEM + X25519 + AES-256-GCM + ML-DSA signatures.
5. **Tamper-Evident Post-Quantum Audit Log**
   - Append-only SHA-256 hash-chained log where every agent action is signed with ML-DSA.

## Requirements

- **Node.js >= 24.0.0** (with native `ml-kem-*` and `ml-dsa-*` support in `node:crypto`)
- **0 external dependencies**

## One-Command Usage

Run the full post-quantum multi-agent demo with a single command (no clone or install needed):

```bash
npx -y github:Osaka-Research/pq-agent demo
```

Or run any CLI command directly:

```bash
npx -y github:Osaka-Research/pq-agent keygen --name planner --role orchestrator --out ./keys
```

Install as a dependency in your project:

```bash
npm install github:Osaka-Research/pq-agent
```

### Local Development

```bash
git clone https://github.com/Osaka-Research/pq-agent.git
cd pq-agent
npm test
npm run demo
```

## JavaScript / TypeScript API

```js
import {
  AgentIdentity,
  AuditLog,
  MemoryVault,
  ReplayGuard,
  issueCapability,
  openEnvelope,
  sealEnvelope,
  signToolCall,
  verifyAgentCard,
  verifyAuditLog,
  verifyToolExecution,
} from 'pq-agent';

// 1. Create post-quantum identities (default: L3 -> ML-KEM-768 + ML-DSA-65 + X25519)
const planner = AgentIdentity.generate({ name: 'planner', role: 'orchestrator' });
const worker = AgentIdentity.generate({ name: 'worker', role: 'executor' });

const plannerCard = planner.exportCard();
const workerCard = worker.exportCard();
verifyAgentCard(plannerCard);
verifyAgentCard(workerCard);

// 2. Hybrid PQ encrypted & signed A2A message
const envelope = sealEnvelope({
  sender: planner,
  recipientCard: workerCard,
  payload: { task: 'Analyze logs', priority: 'high' },
});

const replayGuard = new ReplayGuard();
const { payload } = openEnvelope({
  envelope,
  recipient: worker,
  senderCard: plannerCard,
  replayGuard,
});

// 3. Issue a scoped capability grant & verify signed tool execution
const grant = issueCapability({
  issuer: planner,
  subjectDid: worker.did,
  allowedTools: ['fs.read', 'search.*'],
  ttlMs: 5 * 60 * 1000,
});

const toolCall = signToolCall({
  agent: worker,
  tool: 'fs.read',
  args: { path: '/var/log/app.log' },
  grantId: grant.grantId,
});

verifyToolExecution({
  toolCall,
  agentCard: workerCard,
  grant,
  issuerCard: plannerCard,
  replayGuard,
});

// 4. Post-quantum encrypted agent memory vault
const vault = new MemoryVault(worker);
vault.put('session-summary', { findings: 2, clean: true });
const record = vault.get('session-summary');

// 5. ML-DSA signed, SHA-256 hash-chained audit log
const audit = new AuditLog();
audit.append({ actor: planner, action: 'grant.issued', details: { grantId: grant.grantId } });
audit.append({ actor: worker, action: 'tool.executed', details: { tool: 'fs.read' } });
verifyAuditLog(audit.toJSON(), [plannerCard, workerCard]);
```

## CLI Usage

```bash
# Generate agent keys & public Agent Card
node bin/pq-agent.js keygen --name planner --role orchestrator --out ./keys
node bin/pq-agent.js keygen --name worker --role executor --out ./keys

# Verify an Agent Card
node bin/pq-agent.js verify-card --card ./keys/worker.card.json

# Encrypt & sign a message from planner -> worker
node bin/pq-agent.js encrypt \
  --from ./keys/planner.key.json \
  --to ./keys/worker.card.json \
  --data '{"task":"audit repo"}' \
  --out ./envelope.json

# Decrypt & verify as worker
node bin/pq-agent.js decrypt \
  --key ./keys/worker.key.json \
  --from-card ./keys/planner.card.json \
  --in ./envelope.json

# Run full interactive multi-agent demo
node bin/pq-agent.js demo
```

## Cryptographic Design

| Component | Algorithm | Standard |
| --- | --- | --- |
| Post-Quantum KEM | `ML-KEM-512` / `ML-KEM-768` / `ML-KEM-1024` | NIST FIPS 203 |
| Post-Quantum Signatures | `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` | NIST FIPS 204 |
| Classical Hybrid ECDH | `X25519` | RFC 7748 |
| Key Derivation | `HKDF-SHA-256` (domain-separated) | RFC 5869 |
| Authenticated Encryption | `AES-256-GCM` with canonical header AAD | NIST SP 800-38D |
| Key-at-Rest Protection | `scrypt` + `AES-256-GCM` | RFC 7914 |
| Composition | Encrypt-then-Sign (ML-DSA verified before decapsulation) | — |

## Security Levels

| Level | KEM | Signature | Hybrid Suite |
| --- | --- | --- | --- |
| `L1` | `ML-KEM-512` | `ML-DSA-44` | `X25519-MLKEM512-AES256GCM-MLDSA44` |
| `L3` *(default)* | `ML-KEM-768` | `ML-DSA-65` | `X25519-MLKEM768-AES256GCM-MLDSA65` |
| `L5` | `ML-KEM-1024` | `ML-DSA-87` | `X25519-MLKEM1024-AES256GCM-MLDSA87` |

## License

MIT
