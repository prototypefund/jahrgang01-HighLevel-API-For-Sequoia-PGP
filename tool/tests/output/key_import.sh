#! /bin/bash

. common.sh

# A temp file that we can reuse.
T=$(mktemp)
DEV_NULL=$(mktemp)
PAUL=$(mktemp)
echo -n paul > $PAUL
cleanup "$T" "$DEV_NULL" "$PAUL"

cd artifacts

# Test sq key import.

# It should be no problem to import certificates, even if they are
# invalid.
for k in \
    keys/alice.pgp \
    keys/soft-revoked.pgp
do
    expect success key import $k
done

# We importing a certificate (without secret key material) fails.
expect failure key import keys/alice.pub

expect failure key import keys/alice.pgp /non-existant-file keys/bob.pgp

# Try importing a certificate and a key.
expect failure key import keys/alice.pub keys/bob.pgp

# Try importing two keys.
expect success key import keys/alice.pgp keys/bob.pgp

# Import a keyring.
cat keys/alice.pgp \
    keys/alice.pub \
    keys/bob.pgp \
    keys/two-encryption-subkeys.pgp \
    keys/two-signing-subkeys.pgp \
    keys/hard-revoked.pgp > $T
expect failure key import $T

# No key store => failure.
expect failure --key-store none key import keys/alice.pgp
# No cert store => ok.
expect success --cert-store none key import keys/alice.pgp

# No key store and no cert store => failure.
expect failure --home none key import keys/alice.pgp

# Import an empty file.  This should do nothing and return success.
headline Importing an empty file.
echo -n >$T
expect success key import $T

# Import junk.
headline Importing junk.
echo -n junk >$T
expect failure key import $T

{ sq packet dearmor keys/alice.pgp; echo junk; sq packet dearmor keys/bob.pgp; } >$T
expect failure key import $T
