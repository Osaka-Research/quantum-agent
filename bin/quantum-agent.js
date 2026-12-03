#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  AgentIdentity,
  MemoryVault,
  issueCapability,
  openEnvelope,
  sealEnvelope,
  signToolCall,
  verifyAgentCard,
  verifyToolExecution,
} from '../src/index.js';

function printHelp() {
  console.log(`quantum-agent — Post-Quantum Cryptography CLI for AI Agents
Suite: Hybrid X25519 + ML-KEM (FIPS 203) + AES-256-GCM + ML-DSA (FIPS 204)

Usage:
  quantum-agent keygen --name <name> [--role <role>] [--level L1|L3|L5] [--out <dir>] [--passphrase <pw>]
  quantum-agent verify-card --card <card.json>
  quantum-agent encrypt --from <sender.key.json> --to <recipient.card.json> --data <json-or-text> [--out <env.json>] [--passphrase <pw>]
  quantum-agent decrypt --key <recipient.key.json> --from-card <sender.card.json> --in <env.json> [--passphrase <pw>]
  quantum-agent grant --issuer <issuer.key.json> --subject <did> --tools <t1,t2> [--ttl <sec>] [--out <grant.json>] [--passphrase <pw>]
  quantum-agent sign-tool --agent <agent.key.json> --tool <name> --args <json> [--grant-id <id>] [--out <call.json>] [--passphrase <pw>]
  quantum-agent verify-tool --call <call.json> --agent-card <card.json> [--grant <grant.json> --issuer-card <card.json>]
  quantum-agent vault-put --key <agent.key.json> --vault <vault.json> --name <entry> --value <json-or-text> [--passphrase <pw>]
  quantum-agent vault-get --key <agent.key.json> --vault <vault.json> --name <entry> [--passphrase <pw>]
  quantum-agent demo
`);
}

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i++;
      }
    }
  }
  return flags;
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function writeJson(filePath, data) {
  fs.mkdirSync(path.dirname(path.resolve(filePath)), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
}

function parseDataArg(raw) {
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

function requireFlag(flags, name) {
  if (!flags[name] || flags[name] === true) {
    throw new Error(`Missing required flag --${name}`);
  }
  return String(flags[name]);
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') {
    printHelp();
    return;
  }

  const flags = parseFlags(rest);
  const passphrase = typeof flags.passphrase === 'string' ? flags.passphrase : undefined;

  switch (cmd) {
    case 'keygen': {
      const name = requireFlag(flags, 'name');
      const role = typeof flags.role === 'string' ? flags.role : 'assistant';
      const level = typeof flags.level === 'string' ? flags.level : 'L3';
      const outDir = typeof flags.out === 'string' ? flags.out : '.';
      const capabilities =
        typeof flags.capabilities === 'string'
          ? flags.capabilities.split(',').map((s) => s.trim()).filter(Boolean)
          : [];

      const identity = AgentIdentity.generate({ name, role, level, capabilities });
      const safeName = name.replace(/[^a-zA-Z0-9._-]/g, '_');
      const keyPath = path.join(outDir, `${safeName}.key.json`);
      const cardPath = path.join(outDir, `${safeName}.card.json`);

      writeJson(keyPath, identity.exportPrivateJSON({ passphrase }));
      writeJson(cardPath, identity.exportCard());

      console.log(
        JSON.stringify(
          {
            did: identity.did,
            level: identity.level,
            suite: identity.profile.suite,
            privateKeyFile: keyPath,
            agentCardFile: cardPath,
            encryptedAtRest: Boolean(passphrase),
          },
          null,
          2,
        ),
      );
      break;
    }

    case 'verify-card': {
      const card = readJson(requireFlag(flags, 'card'));
      verifyAgentCard(card);
      console.log(
        JSON.stringify(
          {
            valid: true,
            did: card.did,
            name: card.name,
            role: card.role,
            level: card.level,
            suite: card.suite,
          },
          null,
          2,
        ),
      );
      break;
    }

    case 'encrypt': {
      const sender = AgentIdentity.fromPrivateJSON(readJson(requireFlag(flags, 'from')), {
        passphrase,
      });
      const recipientCard = readJson(requireFlag(flags, 'to'));
      const payload = parseDataArg(requireFlag(flags, 'data'));
      const envelope = sealEnvelope({ sender, recipientCard, payload });
      if (typeof flags.out === 'string') {
        writeJson(flags.out, envelope);
        console.log(JSON.stringify({ sealed: true, envelopeId: envelope.header.id, out: flags.out }));
      } else {
        console.log(JSON.stringify(envelope, null, 2));
      }
      break;
    }

    case 'decrypt': {
      const recipient = AgentIdentity.fromPrivateJSON(readJson(requireFlag(flags, 'key')), {
        passphrase,
      });
      const senderCard = readJson(requireFlag(flags, 'from-card'));
      const envelope = readJson(requireFlag(flags, 'in'));
      const opened = openEnvelope({ envelope, recipient, senderCard });
      console.log(JSON.stringify(opened, null, 2));
      break;
    }

    case 'grant': {
      const issuer = AgentIdentity.fromPrivateJSON(readJson(requireFlag(flags, 'issuer')), {
        passphrase,
      });
      const subjectDid = requireFlag(flags, 'subject');
      const allowedTools = requireFlag(flags, 'tools')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const ttlMs = flags.ttl ? Number(flags.ttl) * 1000 : 10 * 60 * 1000;
      const grant = issueCapability({ issuer, subjectDid, allowedTools, ttlMs });
      if (typeof flags.out === 'string') {
        writeJson(flags.out, grant);
        console.log(JSON.stringify({ issued: true, grantId: grant.grantId, out: flags.out }));
      } else {
        console.log(JSON.stringify(grant, null, 2));
      }
      break;
    }

    case 'sign-tool': {
      const agent = AgentIdentity.fromPrivateJSON(readJson(requireFlag(flags, 'agent')), {
        passphrase,
      });
      const tool = requireFlag(flags, 'tool');
      const args = flags.args ? parseDataArg(String(flags.args)) : {};
      const grantId = typeof flags['grant-id'] === 'string' ? flags['grant-id'] : null;
      const call = signToolCall({ agent, tool, args, grantId });
      if (typeof flags.out === 'string') {
        writeJson(flags.out, call);
        console.log(JSON.stringify({ signed: true, callId: call.callId, out: flags.out }));
      } else {
        console.log(JSON.stringify(call, null, 2));
      }
      break;
    }

    case 'verify-tool': {
      const toolCall = readJson(requireFlag(flags, 'call'));
      const agentCard = readJson(requireFlag(flags, 'agent-card'));
      const grant = typeof flags.grant === 'string' ? readJson(flags.grant) : undefined;
      const issuerCard =
        typeof flags['issuer-card'] === 'string' ? readJson(flags['issuer-card']) : undefined;
      const result = verifyToolExecution({ toolCall, agentCard, grant, issuerCard });
      console.log(JSON.stringify(result, null, 2));
      break;
    }

    case 'vault-put': {
      const identity = AgentIdentity.fromPrivateJSON(readJson(requireFlag(flags, 'key')), {
        passphrase,
      });
      const vaultPath = requireFlag(flags, 'vault');
      const name = requireFlag(flags, 'name');
      const value = parseDataArg(requireFlag(flags, 'value'));
      const vault = fs.existsSync(vaultPath)
        ? MemoryVault.fromJSON(readJson(vaultPath), identity)
        : new MemoryVault(identity);
      const sealed = vault.put(name, value);
      writeJson(vaultPath, vault.exportJSON());
      console.log(
        JSON.stringify({ stored: true, key: name, recordId: sealed.header.recordId, vault: vaultPath }),
      );
      break;
    }

    case 'vault-get': {
      const identity = AgentIdentity.fromPrivateJSON(readJson(requireFlag(flags, 'key')), {
        passphrase,
      });
      const vaultPath = requireFlag(flags, 'vault');
      const name = requireFlag(flags, 'name');
      const vault = MemoryVault.fromJSON(readJson(vaultPath), identity);
      const record = vault.get(name);
      if (!record) {
        throw new Error(`Memory key "${name}" not found in vault`);
      }
      console.log(JSON.stringify(record, null, 2));
      break;
    }

    case 'demo': {
      await import('../examples/multi-agent-demo.js');
      break;
    }

    default:
      throw new Error(`Unknown command "${cmd}". Run "quantum-agent --help" for usage.`);
  }
}

main().catch((err) => {
  console.error(`[quantum-agent error] ${err.code ? `${err.code}: ` : ''}${err.message}`);
  process.exitCode = 1;
});
