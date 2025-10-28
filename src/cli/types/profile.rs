//! OpenPGP profiles.

/// Profiles select versions of the OpenPGP standard.
#[derive(clap::ValueEnum, Debug, Clone, Copy)]
#[allow(non_camel_case_types)]
pub enum Profile {
    /// RFC9580, published in 2024, defines "v6" OpenPGP.
    RFC9580,

    /// RFC4880, published in 2007, defines "v4" OpenPGP.
    RFC4880,

    /// draft-ietf-openpgp: use Ed25519 and composite KEM MLKEM768+X25519 (OpenPGP v4).
    DRAFT_IETF_OPENPGP_PQC_12_V4_Ed25519_MLKEM768x25519,

    /// draft-ietf-openpgp: use Ed25519 and composite KEM MLKEM768+X25519 (OpenPGP v6).
    DRAFT_IETF_OPENPGP_PQC_12_V6_Ed25519_MLKEM768x25519,

    /// draft-ietf-openpgp: Composite signature algorithm MLDSA65+Ed25519, and composite KEM MLKEM768+X25519 (OpenPGP v6).
    DRAFT_IETF_OPENPGP_PQC_12_V6_MLDSA65Ed25519_MLKEM768x25519,

    /// draft-ietf-openpgp: Composite signature algorithm MLDSA87+Ed448, and composite KEM MLKEM1024+X448 (OpenPGP v6).
    DRAFT_IETF_OPENPGP_PQC_12_V6_MLDSA87Ed448_MLKEM1024x448,

    /// draft-ietf-openpgp: SLH-DSA-SHAKE-128s with ML-KEM-768+X25519.
    DRAFT_IETF_OPENPGP_PQC_12_V6_SLHDSA128s,

    /// draft-ietf-openpgp: SLH-DSA-SHAKE-128f with ML-KEM-768+X25519.
    DRAFT_IETF_OPENPGP_PQC_12_V6_SLHDSA128f,

    /// draft-ietf-openpgp: SLH-DSA-SHAKE-256s with ML-KEM-1024+X448.
    DRAFT_IETF_OPENPGP_PQC_12_V6_SLHDSA256s,
}

impl Default for Profile {
    fn default() -> Profile {
        match sequoia_openpgp::Profile::default() {
            sequoia_openpgp::Profile::RFC9580 => Profile::RFC9580,
            sequoia_openpgp::Profile::RFC4880 => Profile::RFC4880,
            _ => Profile::RFC9580,
        }
    }
}

impl From<Profile> for sequoia_openpgp::Profile {
    fn from(p: Profile) -> Self {
        match p {
            Profile::RFC9580 => sequoia_openpgp::Profile::RFC9580,
            Profile::RFC4880 => sequoia_openpgp::Profile::RFC4880,

            Profile::DRAFT_IETF_OPENPGP_PQC_12_V4_Ed25519_MLKEM768x25519
                => sequoia_openpgp::Profile::DRAFT_IETF_OPENPGP_PQC_12_V4_Ed25519_MLKEM768x25519,
            Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_Ed25519_MLKEM768x25519
                => sequoia_openpgp::Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_Ed25519_MLKEM768x25519,
            Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_MLDSA65Ed25519_MLKEM768x25519
                => sequoia_openpgp::Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_MLDSA65Ed25519_MLKEM768x25519,
            Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_MLDSA87Ed448_MLKEM1024x448
                => sequoia_openpgp::Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_MLDSA87Ed448_MLKEM1024x448,
            Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_SLHDSA128s
                => sequoia_openpgp::Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_SLHDSA128s,
            Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_SLHDSA128f
                => sequoia_openpgp::Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_SLHDSA128f,
            Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_SLHDSA256s
                => sequoia_openpgp::Profile::DRAFT_IETF_OPENPGP_PQC_12_V6_SLHDSA256s
        }
    }
}
