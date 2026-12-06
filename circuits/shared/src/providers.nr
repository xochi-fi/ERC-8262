/// Provider set commitment for ERC-8262 circuits

use crate::constants::MAX_PROVIDERS;
use crate::hash::hash16;

/// Compute a commitment to the set of providers and weights used.
/// N must be <= MAX_PROVIDERS (8), since the hash uses a fixed 16-slot array
/// (2 slots per provider: id + weight).
pub fn compute_provider_set_hash<let N: u32>(
    provider_ids: [Field; N],
    weights: [u32; N],
) -> Field {
    assert(N <= MAX_PROVIDERS, "Provider count exceeds MAX_PROVIDERS");
    let mut hash_inputs: [Field; 16] = [0; 16];
    for i in 0..N {
        hash_inputs[i * 2] = provider_ids[i];
        hash_inputs[i * 2 + 1] = weights[i] as Field;
    }
    hash16(hash_inputs)
}

/// Provider 1 alone at weight 100: the single-provider witness the SDK and the fixtures use
/// (`TIER_PROVIDER_SET_HASH`). Registered on the testnet Oracle with the canonical set below.
#[test]
fn test_single_provider_set_hash_vector() {
    let h = compute_provider_set_hash([1, 0, 0, 0, 0, 0, 0, 0], [100, 0, 0, 0, 0, 0, 0, 0]);
    assert(h == 0x14b6becf762f80a24078e62fc9a7eca246b8e406d19962dda817b173f30a94b2);
}

/// Canonical provider set of the testnet config (ERC-8262 "Which set a proof commits to"):
/// the config's expansion {1, 2, 3} under its weights [100, 0, ...], whose hash is the config
/// hash 0x18574f...8405. COMPLIANCE_MULTI_SIGNED proofs carry this, whichever providers sign.
#[test]
fn test_canonical_testnet_provider_set_hash_vector() {
    let weights: [u32; 8] = [100, 0, 0, 0, 0, 0, 0, 0];
    assert(
        crate::risk::compute_config_hash(weights)
            == 0x18574f427f33c6c77af53be06544bd749c9a1db855599d950af61ea613df8405,
    );
    let h = compute_provider_set_hash([1, 2, 3, 0, 0, 0, 0, 0], weights);
    assert(h == 0x1e31e80def51dadadb4125509d0359354b07c3b09f6ff28f555e0db6ff236f5b);
}
