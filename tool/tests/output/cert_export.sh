#! /bin/bash

. common.sh

# A temp file that we can reuse.
T=$(mktemp)
DEV_NULL=$(mktemp)
PAUL=$(mktemp)
echo -n paul > $PAUL
cleanup "$T" "$DEV_NULL" "$PAUL"

cd artifacts

# Test sq cert export.

# It should be no problem to import certificates, even if they are
# invalid.
setup_sq cert import keys/alice.pgp \
         keys/bob.pgp \
         keys/certification-only.pgp \
         keys/debian-cd-signing-key.pgp \
         keys/expired.pgp \
         keys/expired-subkeys.pgp \
         keys/hard-revoked.pgp \
         keys/not-born.pgp \
         keys/not-born-subkeys.pgp \
         keys/only-sha1-priv.pgp \
         keys/paul.pgp \
         keys/peter.pgp \
         keys/soft-revoked-cert.pgp \
         keys/soft-revoked.pgp \
         keys/two-encryption-subkeys.pgp \
         keys/two-signing-subkeys.pgp

for fpr in \
    "$ALICE_FPR" \
    "$BOB_FPR" \
    "$PAUL_FPR" \
    "$PETER_FPR" \
    "$TWO_ENCRYPTION_SUBKEYS_FPR" \
    "$TWO_SIGNING_SUBKEYS_FPR" \
    "$CERTIFICATION_ONLY_FPR" \
    "$EXPIRED_FPR" \
    "$EXPIRED_SUBKEYS_FPR" \
    "$NOT_BORN_FPR" \
    "$NOT_BORN_SUBKEYS_FPR" \
    "$HARD_REVOKED_FPR" \
    "$SOFT_REVOKED_FPR"
do
    expect success cert export --cert $fpr
done

# Try to export by email address.  This fails, because the binding is
# not authenticated.
expect failure cert export --cert-email "$ALICE_EMAIL"

setup_sq pki link add --cert $ALICE_FPR --email "$ALICE_EMAIL"
expect success cert export --cert-email "$ALICE_EMAIL"

expect success cert export --cert-grep "$ALICE_EMAIL"
