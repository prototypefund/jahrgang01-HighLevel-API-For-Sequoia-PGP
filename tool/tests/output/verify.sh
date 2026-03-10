#! /bin/bash

. common.sh

# A temp file that we can reuse.
T=$(mktemp)
cleanup "$T"

cd artifacts

# Verify a message signed by Alice and Bob.
expect success verify --message signed-message-alice-bob.pgp --signer-file keys/alice.pgp
expect success verify --message signed-message-alice-bob.pgp --signer-file keys/bob.pgp
expect success verify --message signed-message-alice-bob.pgp --signer-file keys/alice.pgp --signer-file keys/bob.pgp

# Require 3 signatures (we only have two)
expect failure verify --signatures 3 --message signed-message-alice-bob.pgp --signer-file keys/alice.pgp --signer-file keys/bob.pgp

# Don't pass any signatures.  It should fail.
expect failure verify --message signed-message-alice-bob.pgp

# Import the certificates and mark Alice's as authenticated.
setup_sq cert import keys/alice.pgp keys/bob.pgp
setup_sq pki link add --cert $ALICE_FPR --all

# Check that we can use the cert store.
expect success verify --message signed-message-alice-bob.pgp

# Alice and Bob are in the cert store, but only Alice's certificate is
# authenticated.
expect failure verify --signatures 2 --message signed-message-alice-bob.pgp

# If we designate Bob as an authorized signer, then we should succeed.
expect success verify --signer $BOB_FPR --message signed-message-alice-bob.pgp

# Check that the WoT is not used when we specify --signer-file.
expect failure verify --message signed-message-alice-bob.pgp --signer-file keys/paul.pgp

# Disable the WoT.
expect failure --cert-store none verify --message signed-message-alice-bob.pgp

# SHA-1
expect failure verify --message signed-message-only-sha1.pgp --signer-file keys/only-sha1-priv.pgp

# soft-revoked-cert.pgp
expect failure verify --message signed-message-soft-revoked-cert.pgp --signer-file keys/soft-revoked-cert.pgp



# Download uses verify.  So test it too.
expect success download --overwrite --url file://SHA512SUMS --signature-url file://SHA512SUMS.sign --output "$T" --signer-file keys/debian-cd-signing-key.pgp

# Import the certificate.
setup_sq cert import keys/debian-cd-signing-key.pgp
expect failure download --overwrite --url file://SHA512SUMS --signature-url file://SHA512SUMS.sign --output "$T"

# Mark it as authenticated.
setup_sq pki link add --cert DF9B9C49EAA9298432589D76DA87E80D6294BE9B --all
expect success download --overwrite --url file://SHA512SUMS --signature-url file://SHA512SUMS.sign --output "$T"


# Decrypt uses verify.

# We don't have the decryption key.
expect failure decrypt signed-encrypted-bob-from-peter.pgp

# Can decrypt (when --signer-file is not given, --signatures=0 is the default).
expect success decrypt signed-encrypted-bob-from-peter.pgp --recipient-file keys/bob.pgp
expect failure decrypt --signatures 1 signed-encrypted-bob-from-peter.pgp --recipient-file keys/bob.pgp
# Wrong signer (when --signer-file is given, --signatures=1 is the default).
expect failure decrypt signed-encrypted-bob-from-peter.pgp --recipient-file keys/bob.pgp --signer-file keys/alice.pgp

expect success decrypt signed-encrypted-bob-from-peter.pgp --recipient-file keys/bob.pgp --signer-file keys/peter.pgp

setup_sq cert import keys/peter.pgp
expect failure decrypt --signatures 1 signed-encrypted-bob-from-peter.pgp --recipient-file keys/bob.pgp

setup_sq pki link add --cert $PETER_FPR --all
expect success decrypt --signatures 1 signed-encrypted-bob-from-peter.pgp --recipient-file keys/bob.pgp
