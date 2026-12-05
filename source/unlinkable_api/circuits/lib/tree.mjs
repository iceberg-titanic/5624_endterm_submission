// Off-chain mirror of the pool contract's incremental Merkle tree.
// Leaves are appended left to right; an empty subtree at level i hashes to
// zeros[i], with zeros[0] = ZERO_LEAF and zeros[i+1] = H(zeros[i], zeros[i]).
import { poseidonHash } from "./notes.mjs";
import { TREE_DEPTH, ZERO_LEAF } from "./params.mjs";

export class MerkleTree {
  /** Use MerkleTree.create(); the constructor needs precomputed zeros. */
  constructor(depth, zeros) {
    this.depth = depth;
    this.zeros = zeros;
    // levels[i] holds the nodes of level i that cover at least one real leaf.
    this.levels = Array.from({ length: depth + 1 }, () => []);
  }

  static async create(depth = TREE_DEPTH) {
    const zeros = [ZERO_LEAF];
    for (let i = 0; i < depth; i++) zeros.push(await poseidonHash([zeros[i], zeros[i]]));
    return new MerkleTree(depth, zeros);
  }

  get size() {
    return this.levels[0].length;
  }

  node(level, index) {
    const value = this.levels[level][index];
    return value === undefined ? this.zeros[level] : value;
  }

  /** Appends a leaf, returns its index. */
  async insert(leaf) {
    const leafIndex = this.size;
    if (leafIndex >= 2 ** this.depth) throw new Error("Merkle tree is full");
    this.levels[0].push(leaf);
    let index = leafIndex;
    for (let level = 0; level < this.depth; level++) {
      const parent = index >> 1;
      this.levels[level + 1][parent] = await poseidonHash([
        this.node(level, parent * 2),
        this.node(level, parent * 2 + 1),
      ]);
      index = parent;
    }
    return leafIndex;
  }

  root() {
    return this.node(this.depth, 0);
  }

  /** Authentication path for the leaf at `leafIndex` (circuit input format). */
  path(leafIndex) {
    if (leafIndex < 0 || leafIndex >= this.size) throw new Error("leaf index out of range");
    const pathElements = [];
    const pathIndices = [];
    let index = leafIndex;
    for (let level = 0; level < this.depth; level++) {
      pathElements.push(this.node(level, index ^ 1));
      pathIndices.push(index & 1);
      index >>= 1;
    }
    return { pathElements, pathIndices };
  }
}
