pragma circom 2.1.6;

// ---------------------------------------------------------------------------
// TUNABLE PARAMETERS (circom requires includes before definitions, so the
// tunables live in this file and spend.circom includes it first).
// TREE_DEPTH must equal the treeDepth constructor argument of the pool
// contract and TREE_DEPTH in circuits/lib/params.mjs.
// VALUE_BITS bounds every note value and every public amount.
// ---------------------------------------------------------------------------
function TREE_DEPTH() { return 20; }
function VALUE_BITS() { return 64; }
