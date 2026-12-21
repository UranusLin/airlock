// Copies the ABI and creation bytecode of the two contracts from forge's
// out/ into artifacts/ (committed: the box has no compiler), with the
// compiler settings and the bytecode's hashes. Run after `forge build`.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const toml = readFileSync(join(here, 'foundry.toml'), 'utf8');
const setting = (k) => /^\s*(\S+)\s*=\s*"?([^"\n]+)"?/m.exec(toml.split('\n').find((l) => l.startsWith(`${k} `)) ?? '')?.[2] ?? null;
for (const name of ['EvidenceAnchor', 'AirlockTestToken']) {
  const out = JSON.parse(readFileSync(join(here, 'out', `${name}.sol`, `${name}.json`), 'utf8'));
  const bytecode = out.bytecode.object;
  const bytes = Buffer.from(bytecode.slice(2), 'hex');
  const file = join(here, 'artifacts', `${name}.json`);
  // Recorded addresses (chain id -> address) are kept only while the bytecode is the same.
  const before = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null;
  const artifact = {
    contract: name,
    source: `contracts/src/${name}.sol`,
    source_sha256: createHash('sha256')
      .update(readFileSync(join(here, 'src', `${name}.sol`)))
      .digest('hex'),
    compiler: `solc ${setting('solc_version')}`,
    evm_version: setting('evm_version'),
    optimizer_runs: Number(setting('optimizer_runs')),
    metadata_hash: 'none (bytecode_hash = "none", cbor_metadata = false)',
    bytecode_sha256: createHash('sha256').update(bytes).digest('hex'),
    deployed: before && before.bytecode === bytecode ? (before.deployed ?? {}) : {},
    abi: out.abi,
    bytecode,
  };
  writeFileSync(file, `${JSON.stringify(artifact, null, 2)}\n`);
  console.log(name, artifact.compiler, 'bytecode sha256', artifact.bytecode_sha256, bytes.length, 'bytes');
}
