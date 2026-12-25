-- Post-quantum cryptography (CAP-SEC-031). Organization signing keys may now be ML-DSA-65
-- (FIPS 204) next to Ed25519; attestations carry both signatures. The admission policy can
-- require the post-quantum one.
ALTER TABLE signing_keys ADD CONSTRAINT signing_keys_algorithm_check CHECK (algorithm IN ('ed25519', 'ml-dsa-65'));
ALTER TABLE sc_policy ADD COLUMN require_post_quantum boolean NOT NULL DEFAULT false;
