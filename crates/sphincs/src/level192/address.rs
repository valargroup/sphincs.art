//! The fixed address encoding for the leanSPHINCS-192-v1 hash transcript.

pub(super) const ADDRESS_LEN: usize = 16;

// Hash types (low five bits of byte 7 of the address).
pub(super) const TWEAK_PRF: u8 = 0;
pub(super) const TWEAK_CHAIN: u8 = 1;
pub(super) const TWEAK_LEAF: u8 = 2;
pub(super) const TWEAK_NODE: u8 = 3;
pub(super) const TWEAK_ENC: u8 = 4;
pub(super) const TWEAK_PARAMETER: u8 = 5;
pub(super) const TWEAK_RANDOMIZER: u8 = 7;
pub(super) const TWEAK_MSG: u8 = 12;
/// A pruned key's surrogate siblings (the kept subtree's position comes from the low bits of `P`).
pub(super) const TWEAK_SURROGATE: u8 = 13;
// The forest: seed derivation, chains, child leaves, sub-tree nodes, super-children, top-tree nodes.
pub(super) const TWEAK_FOREST_PRF: u8 = 14;
pub(super) const TWEAK_FCHAIN: u8 = 15;
pub(super) const TWEAK_CHILD_LEAF: u8 = 16;
pub(super) const TWEAK_SUB_NODE: u8 = 17;
pub(super) const TWEAK_SUPER_CHILD: u8 = 18;
pub(super) const TWEAK_TOP_NODE: u8 = 19;

/// The address of a hash call: its type, a chain step, the layer and the tree, and two fields,
/// `hi < 2^24` and `lo`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Tweak {
    pub(super) t: u8,
    step: u8,
    layer: u8,
    tree: u32,
    hi: u32,
    lo: u32,
}

pub(super) fn tweak(t: u8, hi: u32, lo: u32) -> Tweak {
    assert!(t < 32 && hi < 1 << 24);
    Tweak { t, step: 0, layer: 0, tree: 0, hi, lo }
}

impl Tweak {
    /// The same address at chain step `step < 8`.
    pub fn step(self, step: usize) -> Self {
        assert!(step < 8);
        Self { step: step as u8, ..self }
    }

    /// The same address in tree `tree` of layer `layer` (layers counted from the bottom).
    pub fn at(self, layer: usize, tree: u32) -> Self {
        Self { layer: layer as u8, tree, ..self }
    }
}

/// The 16 bytes that follow `P` in a hash input:
/// `[lo:4 | hi:3 | t + 32 step:1 | layer:1 | tree:4 | 0^3]`, the fields little endian. The layer and
/// the tree are 0 in a one-layer key and in the forest.
pub(super) fn address(tw: &Tweak) -> [u8; ADDRESS_LEN] {
    let mut out = [0u8; ADDRESS_LEN];
    out[..4].copy_from_slice(&tw.lo.to_le_bytes());
    out[4..7].copy_from_slice(&tw.hi.to_le_bytes()[..3]);
    out[7] = tw.t | tw.step << 5;
    out[8] = tw.layer;
    out[9..13].copy_from_slice(&tw.tree.to_le_bytes());
    out
}
