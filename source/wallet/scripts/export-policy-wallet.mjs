// TUNABLE PARAMETERS
const ARTIFACT = '../../contracts/out/PolicyWallet.sol/PolicyWallet.json'   // written by `forge build` in Iceberg/contracts
const OUTPUT = '../owner/policy-wallet.bytecode.json'                        // read by the owner page (git-ignored)

// Copies the PolicyWallet creation bytecode from the Foundry build into the owner page.
// Usage (from Iceberg/wallet):  npm run owner:export      (run `forge build` in ../contracts first)
// Local only: reads one file, writes one file. No network.

import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'

const here = (p) => new URL(p, import.meta.url)
let artifact
try {
  artifact = JSON.parse(readFileSync(here(ARTIFACT), 'utf8'))
} catch {
  console.error('PolicyWallet build output not found. Run `forge build` in Iceberg/contracts first.')
  process.exit(1)
}
const bytecode = artifact?.bytecode?.object
if (typeof bytecode !== 'string' || !/^0x[0-9a-f]+$/i.test(bytecode) || bytecode.length < 100) {
  console.error('The build output has no creation bytecode.')
  process.exit(1)
}
const sha256 = createHash('sha256').update(bytecode.toLowerCase()).digest('hex')
// The constructor's input types: Iceberg's engine refuses a build whose constructor cannot take the one-transaction setup.
const ctor = (artifact.abi || []).find((x) => x.type === 'constructor')
const constructor = ctor ? ctor.inputs.map((i) => i.type) : []
writeFileSync(here(OUTPUT), JSON.stringify({ contract: 'PolicyWallet', bytecode, sha256, constructor }) + '\n')
console.log(`PolicyWallet bytecode exported (sha256 ${sha256.slice(0, 16)}…).`)
