import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  AgentIdentity,
  AuditLog,
  MemoryVault,
  ReplayGuard,
  SecurityError,
  canonicalize,
  issueCapability,
  openEnvelope,
  sealEnvelope,
  signToolCall,
  verifyAgentCard,
  verifyAuditLog,
  verifyToolExecution,
} from '../src/index.js';

test('canonicalize produces identical output regardless of object key order', () => {
  const a = { z: 1, a: { c: 3, b: 2 }, arr: [{ y: 2, x: 1 }] };
  const b = { arr: [{ x: 1, y: 2 }], a: { b: 2, c: 3 }, z: 1 };
  assert.equal(canonicalize(a), canonicalize(b));
});

test('AgentIdentity generates valid identities across L1, L3, and L5 security levels', () => {
  for (const level of ['L1', 'L3', 'L5']) {
    const agent = AgentIdentity.generate({
      name: `agent-${level}`,
      role: 'tester',
      capabilities: ['test'],
      level,
    });
    assert.match(agent.did, /^did:pq:[A-Za-z0-9_-]{32}$/);
    const card = agent.exportCard();
    assert.equal(verifyAgentCard(card), true);

    // Tampering with card name must fail signature verification
    const tampered = { ...card, name: 'evil-agent' };
    assert.throws(() => verifyAgentCard(tampered), (err) => err instanceof SecurityError && err.code === 'INVALID_SIGNATURE');

    // Tampering with DID must fail DID binding check
    const wrongDid = { ...card, did: 'did:pq:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };
    assert.throws(() => verifyAgentCard(wrongDid), (err) => err instanceof SecurityError && err.code === 'DID_MISMATCH');
  }
});

test('AgentIdentity exportPrivateJSON / fromPrivateJSON works plaintext and passphrase-encrypted', () => {
  const original = AgentIdentity.generate({ name: 'vault-owner', level: 'L3' });

  const plainExport = original.exportPrivateJSON();
  const restoredPlain = AgentIdentity.fromPrivateJSON(plainExport);
  assert.equal(restoredPlain.did, original.did);

  const encExport = original.exportPrivateJSON({ passphrase: 'correct-horse-battery-staple' });
  assert.equal(encExport.v, 'pq-agent/identity-enc-v1');
  assert.equal(encExport.privateKeys, undefined);

  assert.throws(
    () => AgentIdentity.fromPrivateJSON(encExport),
    (err) => err instanceof SecurityError && err.code === 'PASSPHRASE_REQUIRED',
  );
  assert.throws(
    () => AgentIdentity.fromPrivateJSON(encExport, { passphrase: 'wrong-password' }),
    (err) => err instanceof SecurityError && err.code === 'DECRYPTION_FAILED',
  );

  const restoredEnc = AgentIdentity.fromPrivateJSON(encExport, {
    passphrase: 'correct-horse-battery-staple',
  });
  assert.equal(restoredEnc.did, original.did);
  assert.equal(verifyAgentCard(restoredEnc.exportCard()), true);
});

test('Hybrid A2A envelope seals, opens, detects tampering, expiration, and replays', () => {
  const alice = AgentIdentity.generate({ name: 'alice', level: 'L3' });
  const bob = AgentIdentity.generate({ name: 'bob', level: 'L5' }); // cross-level interop!
  const charlie = AgentIdentity.generate({ name: 'charlie', level: 'L3' });

  const aliceCard = alice.exportCard();
  const bobCard = bob.exportCard();

  const payload = { instruction: 'Run quantum-safe check', secrets: [1, 2, 3] };
  const envelope = sealEnvelope({
    sender: alice,
    recipientCard: bobCard,
    payload,
    ttlMs: 60_000,
    meta: { channel: 'ops' },
  });

  const guard = new ReplayGuard();
  const opened = openEnvelope({
    envelope,
    recipient: bob,
    senderCard: aliceCard,
    replayGuard: guard,
  });

  assert.deepEqual(opened.payload, payload);
  assert.equal(opened.senderDid, alice.did);
  assert.equal(opened.recipientDid, bob.did);
  assert.deepEqual(opened.meta, { channel: 'ops' });

  // Replay must be rejected
  assert.throws(
    () => openEnvelope({ envelope, recipient: bob, senderCard: aliceCard, replayGuard: guard }),
    (err) => err instanceof SecurityError && err.code === 'REPLAY_DETECTED',
  );

  // Wrong recipient must be rejected
  assert.throws(
    () => openEnvelope({ envelope, recipient: charlie, senderCard: aliceCard }),
    (err) => err instanceof SecurityError && err.code === 'WRONG_RECIPIENT',
  );

  // Tampered ciphertext must fail ML-DSA signature check before decryption
  const tamperedCt = structuredClone(envelope);
  tamperedCt.ciphertext = `${tamperedCt.ciphertext.slice(0, -2)}AA`;
  assert.throws(
    () => openEnvelope({ envelope: tamperedCt, recipient: bob, senderCard: aliceCard }),
    (err) => err instanceof SecurityError && err.code === 'INVALID_SIGNATURE',
  );

  // Expired envelope must be rejected
  assert.throws(
    () =>
      openEnvelope({
        envelope,
        recipient: bob,
        senderCard: aliceCard,
        nowMs: Date.now() + 120_000,
      }),
    (err) => err instanceof SecurityError && err.code === 'ENVELOPE_EXPIRED',
  );
});

test('Capability grants and signed tool calls enforce scopes, integrity, expiry, and replay protection', () => {
  const orchestrator = AgentIdentity.generate({ name: 'orchestrator' });
  const worker = AgentIdentity.generate({ name: 'worker' });
  const rogue = AgentIdentity.generate({ name: 'rogue' });

  const orchCard = orchestrator.exportCard();
  const workerCard = worker.exportCard();
  const rogueCard = rogue.exportCard();

  const grant = issueCapability({
    issuer: orchestrator,
    subjectDid: worker.did,
    allowedTools: ['fs.read', 'search.*'],
    ttlMs: 60_000,
  });

  const guard = new ReplayGuard();

  // Exact match allowed
  const readCall = signToolCall({
    agent: worker,
    tool: 'fs.read',
    args: { path: '/tmp/report.txt' },
    grantId: grant.grantId,
  });
  const res1 = verifyToolExecution({
    toolCall: readCall,
    agentCard: workerCard,
    grant,
    issuerCard: orchCard,
    replayGuard: guard,
  });
  assert.equal(res1.valid, true);
  assert.equal(res1.tool, 'fs.read');

  // Prefix wildcard match allowed
  const searchCall = signToolCall({
    agent: worker,
    tool: 'search.web',
    args: { q: 'NIST FIPS 203' },
    grantId: grant.grantId,
  });
  const res2 = verifyToolExecution({
    toolCall: searchCall,
    agentCard: workerCard,
    grant,
    issuerCard: orchCard,
    replayGuard: guard,
  });
  assert.equal(res2.valid, true);

  // Replay of previous tool call rejected
  assert.throws(
    () =>
      verifyToolExecution({
        toolCall: readCall,
        agentCard: workerCard,
        grant,
        issuerCard: orchCard,
        replayGuard: guard,
      }),
    (err) => err instanceof SecurityError && err.code === 'REPLAY_DETECTED',
  );

  // Unauthorized tool blocked
  const execCall = signToolCall({
    agent: worker,
    tool: 'shell.exec',
    args: { cmd: 'rm -rf /' },
    grantId: grant.grantId,
  });
  assert.throws(
    () =>
      verifyToolExecution({
        toolCall: execCall,
        agentCard: workerCard,
        grant,
        issuerCard: orchCard,
      }),
    (err) => err instanceof SecurityError && err.code === 'TOOL_NOT_AUTHORIZED',
  );

  // Tampered arguments detected
  const tamperedArgs = structuredClone(searchCall);
  tamperedArgs.args = { q: 'exfiltrate secrets' };
  assert.throws(
    () =>
      verifyToolExecution({
        toolCall: tamperedArgs,
        agentCard: workerCard,
        grant,
        issuerCard: orchCard,
      }),
    (err) => err instanceof SecurityError && err.code === 'ARGS_TAMPERED',
  );

  // Another agent cannot hijack worker's grant
  const rogueCall = signToolCall({
    agent: rogue,
    tool: 'fs.read',
    args: { path: '/etc/shadow' },
    grantId: grant.grantId,
  });
  assert.throws(
    () =>
      verifyToolExecution({
        toolCall: rogueCall,
        agentCard: rogueCard,
        grant,
        issuerCard: orchCard,
      }),
    (err) => err instanceof SecurityError && err.code === 'GRANT_SUBJECT_MISMATCH',
  );
});

test('MemoryVault encrypts at rest, roundtrips JSON export/import, and detects tampering', () => {
  const agent = AgentIdentity.generate({ name: 'memory-agent' });
  const other = AgentIdentity.generate({ name: 'other-agent' });

  const vault = new MemoryVault(agent);
  vault.put('api-token', { provider: 'openai', token: 'sk-test-1234' }, { scope: 'prod' });
  vault.put('user-pref', 'concise responses');

  assert.equal(vault.list().length, 2);

  const exported = vault.exportJSON();
  const serialized = JSON.stringify(exported);
  assert.equal(serialized.includes('sk-test-1234'), false);
  assert.equal(serialized.includes('concise responses'), false);

  const restored = MemoryVault.fromJSON(JSON.parse(serialized), agent);
  const rec = restored.get('api-token');
  assert.deepEqual(rec.value, { provider: 'openai', token: 'sk-test-1234' });
  assert.deepEqual(rec.metadata, { scope: 'prod' });

  // Different agent cannot open vault
  assert.throws(
    () => MemoryVault.fromJSON(exported, other),
    (err) => err instanceof SecurityError && err.code === 'OWNER_MISMATCH',
  );

  // Tampered vault entry fails signature verification
  const tampered = structuredClone(exported);
  tampered.entries['user-pref'].ciphertext = 'AAAA';
  const tamperedVault = MemoryVault.fromJSON(tampered, agent);
  assert.throws(
    () => tamperedVault.get('user-pref'),
    (err) => err instanceof SecurityError && err.code === 'INVALID_SIGNATURE',
  );
});

test('AuditLog builds an ML-DSA signed hash chain and detects tampering or deletion', () => {
  const a1 = AgentIdentity.generate({ name: 'agent-1' });
  const a2 = AgentIdentity.generate({ name: 'agent-2' });
  const cards = [a1.exportCard(), a2.exportCard()];

  const log = new AuditLog();
  log.append({ actor: a1, action: 'session.start', details: { id: 1 } });
  log.append({ actor: a2, action: 'tool.run', details: { tool: 'fs.read' } });
  log.append({ actor: a1, action: 'session.end', details: { ok: true } });

  const entries = log.toJSON();
  const status = verifyAuditLog(entries, cards);
  assert.equal(status.valid, true);
  assert.equal(status.count, 3);

  // Modifying an earlier entry breaks verification
  const modified = structuredClone(entries);
  modified[1].details.tool = 'shell.exec';
  assert.throws(
    () => verifyAuditLog(modified, cards),
    (err) => err instanceof SecurityError && err.code === 'HASH_MISMATCH',
  );

  // Deleting an entry breaks sequence/chain
  const deleted = [entries[0], entries[2]];
  assert.throws(
    () => verifyAuditLog(deleted, cards),
    (err) => err instanceof SecurityError && err.code === 'SEQUENCE_BROKEN',
  );
});

test('CLI end-to-end workflow: keygen, encrypt, decrypt, grant, sign-tool, verify-tool, vault', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pq-agent-cli-'));
  const cli = path.resolve('bin/quantum-agent.js');
  const runCli = (args) =>
    JSON.parse(execFileSync(process.execPath, [cli, ...args], { encoding: 'utf8' }));

  try {
    const aliceOut = runCli(['keygen', '--name', 'alice', '--out', tmpDir, '--passphrase', 'pw123']);
    const bobOut = runCli(['keygen', '--name', 'bob', '--out', tmpDir]);

    const cardCheck = runCli(['verify-card', '--card', bobOut.agentCardFile]);
    assert.equal(cardCheck.valid, true);

    const envFile = path.join(tmpDir, 'msg.json');
    runCli([
      'encrypt',
      '--from',
      aliceOut.privateKeyFile,
      '--passphrase',
      'pw123',
      '--to',
      bobOut.agentCardFile,
      '--data',
      '{"hello":"quantum-agent"}',
      '--out',
      envFile,
    ]);

    const dec = runCli([
      'decrypt',
      '--key',
      bobOut.privateKeyFile,
      '--from-card',
      aliceOut.agentCardFile,
      '--in',
      envFile,
    ]);
    assert.deepEqual(dec.payload, { hello: 'quantum-agent' });

    const grantFile = path.join(tmpDir, 'grant.json');
    const grantRes = runCli([
      'grant',
      '--issuer',
      aliceOut.privateKeyFile,
      '--passphrase',
      'pw123',
      '--subject',
      bobOut.did,
      '--tools',
      'db.query',
      '--out',
      grantFile,
    ]);

    const callFile = path.join(tmpDir, 'call.json');
    runCli([
      'sign-tool',
      '--agent',
      bobOut.privateKeyFile,
      '--tool',
      'db.query',
      '--args',
      '{"sql":"SELECT 1"}',
      '--grant-id',
      grantRes.grantId,
      '--out',
      callFile,
    ]);

    const verifiedTool = runCli([
      'verify-tool',
      '--call',
      callFile,
      '--agent-card',
      bobOut.agentCardFile,
      '--grant',
      grantFile,
      '--issuer-card',
      aliceOut.agentCardFile,
    ]);
    assert.equal(verifiedTool.valid, true);
    assert.equal(verifiedTool.tool, 'db.query');

    const vaultFile = path.join(tmpDir, 'bob.vault.json');
    runCli([
      'vault-put',
      '--key',
      bobOut.privateKeyFile,
      '--vault',
      vaultFile,
      '--name',
      'secret-note',
      '--value',
      '{"pin":4242}',
    ]);
    const gotVault = runCli([
      'vault-get',
      '--key',
      bobOut.privateKeyFile,
      '--vault',
      vaultFile,
      '--name',
      'secret-note',
    ]);
    assert.deepEqual(gotVault.value, { pin: 4242 });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
