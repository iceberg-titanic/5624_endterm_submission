// Command-line bridge used by the Foundry tests through vm.ffi.
// Prints one ABI-encoded hex blob (uint256 words only) on stdout.
//
//   node ffi.mjs poseidon <a> <b>
//       -> (uint256 hash)
//   node ffi.mjs note <s> <v>
//       -> (uint256 keyHash, uint256 commitment, uint256 nullifier)
//   node ffi.mjs root [leaf,leaf,...]
//       -> (uint256 root)
//   node ffi.mjs spend <s> <v> <leafIndex> <amountOut> <sChange> <extDataHash> <leaf,leaf,...>
//       -> (uint256[8] proof, uint256 root, uint256 nullifier, uint256 changeCommitment)
//
// TEST-ONLY: secrets arrive as command-line arguments.
import {
  MerkleTree,
  commitmentFromSecret,
  noteKeyHash,
  noteNullifier,
  poseidonHash,
  proveSpend,
  shutdownProver,
} from "../lib/index.mjs";

const encodeWords = (words) =>
  "0x" + words.map((word) => BigInt(word).toString(16).padStart(64, "0")).join("");

async function buildTree(leaves) {
  const tree = await MerkleTree.create();
  for (const leaf of leaves.split(",").filter(Boolean)) await tree.insert(BigInt(leaf));
  return tree;
}

const commands = {
  async poseidon([a, b]) {
    return [await poseidonHash([BigInt(a), BigInt(b)])];
  },

  async note([s, v]) {
    const secret = BigInt(s);
    return [
      await noteKeyHash(secret),
      await commitmentFromSecret(secret, BigInt(v)),
      await noteNullifier(secret),
    ];
  },

  async root([leaves = ""]) {
    return [(await buildTree(leaves)).root()];
  },

  async spend([s, v, leafIndex, amountOut, sChange, extDataHash, leaves]) {
    const tree = await buildTree(leaves);
    const { proof, publicSignals } = await proveSpend({
      s: BigInt(s),
      v: BigInt(v),
      leafIndex: Number(leafIndex),
      tree,
      amountOut: BigInt(amountOut),
      sChange: BigInt(sChange),
      extDataHash: BigInt(extDataHash),
    });
    return [...proof, publicSignals.root, publicSignals.nf, publicSignals.cmChange];
  },
};

const [command, ...args] = process.argv.slice(2);
const handler = commands[command];
if (!handler) {
  console.error("unknown command: " + command);
  process.exit(2);
}
handler(args).then(
  async (words) => {
    process.stdout.write(encodeWords(words));
    await shutdownProver();
    process.exit(0);
  },
  (error) => {
    console.error(error);
    process.exit(1);
  },
);
