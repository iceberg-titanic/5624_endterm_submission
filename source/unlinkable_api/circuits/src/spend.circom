pragma circom 2.1.6;

// Tunable parameters: see params.circom.
include "params.circom";
include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/bitify.circom";

// Recomputes the Merkle root from a leaf and its authentication path.
// pathIndices[i] = 1 means the running node is the RIGHT child at level i.
template MerkleRoot(depth) {
    signal input leaf;
    signal input pathElements[depth];
    signal input pathIndices[depth];
    signal output root;

    signal node[depth + 1];
    signal left[depth];
    signal right[depth];
    component hashers[depth];

    node[0] <== leaf;
    for (var i = 0; i < depth; i++) {
        pathIndices[i] * (pathIndices[i] - 1) === 0;
        left[i] <== node[i] + pathIndices[i] * (pathElements[i] - node[i]);
        right[i] <== pathElements[i] + node[i] - left[i];
        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== left[i];
        hashers[i].inputs[1] <== right[i];
        node[i + 1] <== hashers[i].out;
    }
    root <== node[depth];
}

// Spend (spec section 6.3). One circuit serves requestSession and withdraw.
template Spend(depth, valueBits) {
    // private
    signal input s;
    signal input v;
    signal input pathElements[depth];
    signal input pathIndices[depth];
    signal input sChange;
    // public
    signal input root;
    signal input nf;
    signal input amountOut;
    signal input cmChange;
    signal input extDataHash;

    // 1. k = Poseidon(s); cm = Poseidon(k, v)
    component keyHash = Poseidon(1);
    keyHash.inputs[0] <== s;
    component commitment = Poseidon(2);
    commitment.inputs[0] <== keyHash.out;
    commitment.inputs[1] <== v;

    // 2. Merkle membership
    component tree = MerkleRoot(depth);
    tree.leaf <== commitment.out;
    for (var i = 0; i < depth; i++) {
        tree.pathElements[i] <== pathElements[i];
        tree.pathIndices[i] <== pathIndices[i];
    }
    tree.root === root;

    // 3. nf = Poseidon(s, 1)
    component nullifier = Poseidon(2);
    nullifier.inputs[0] <== s;
    nullifier.inputs[1] <== 1;
    nullifier.out === nf;

    // 4. Range checks: v, amountOut and v - amountOut each fit in valueBits,
    //    so v >= amountOut and nothing wraps around the field.
    signal change;
    change <== v - amountOut;
    component vBits = Num2Bits(valueBits);
    vBits.in <== v;
    component outBits = Num2Bits(valueBits);
    outBits.in <== amountOut;
    component changeBits = Num2Bits(valueBits);
    changeBits.in <== change;

    // 5. cmChange = Poseidon(Poseidon(sChange), v - amountOut)
    component changeKey = Poseidon(1);
    changeKey.inputs[0] <== sChange;
    component changeCommitment = Poseidon(2);
    changeCommitment.inputs[0] <== changeKey.out;
    changeCommitment.inputs[1] <== change;
    changeCommitment.out === cmChange;

    // 6. Bind extDataHash into the proof. Without a constraint that touches
    //    it, the signal could be changed without invalidating the proof.
    signal extDataSquare;
    extDataSquare <== extDataHash * extDataHash;
}

component main {public [root, nf, amountOut, cmChange, extDataHash]} =
    Spend(TREE_DEPTH(), VALUE_BITS());
