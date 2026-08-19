#! /bin/bash

. common.sh

# A temp file that we can reuse.
T=$(mktemp)
DEV_NULL=$(mktemp)
PAUL=$(mktemp)
echo -n paul > $PAUL
cleanup "$T" "$DEV_NULL" "$PAUL"

cd artifacts

# Test sq cert import.

# It should be no problem to import certificates, even if they are
# invalid.
for k in \
    keys/alice.pgp \
    keys/alice.pub \
    keys/soft-revoked.pgp
do
    expect success cert import $k
done

expect failure cert import keys/alice.pgp /non-existant-file keys/bob.pgp

# Import multiple keys.
expect success cert import keys/alice.pub keys/bob.pgp

# Import a keyring.
cat keys/alice.pgp \
    keys/alice.pub \
    keys/bob.pgp \
    keys/two-encryption-subkeys.pgp \
    keys/two-signing-subkeys.pgp \
    keys/hard-revoked.pgp > $T
expect success cert import $T

# Import some revocation certificates.

expect success cert import keys/alice.rev-bare

# Not yet imported.
expect failure cert import keys/paul.rev-bare
expect failure cert import keys/paul.rev-bare keys/paul.pgp
expect success cert import keys/paul.pgp keys/paul.rev-bare

# Import multiple revocation certificates.
expect success cert import keys/alice.rev-bare keys/soft-revoked.rev-bare keys/bob.pgp

# We refuse to import multiple revocations in a single block.
expect failure cert import keys/alice-bob.rev-bare

# But if there are multiple revocation certificates in separate
# blocks, we import the first one.
cat keys/alice.rev-bare keys/bob.rev-bare > $T
expect success cert import $T

# Autocrypt.

expect success cert import ../../data/autocrypt/E43FF9D5-ABE5-42D4-852F-4692FB643B10@probier.email.eml
expect success cert import ../../data/autocrypt/signed.eml

# Bad data.

{ echo "From: Alice <alice@example.org>"; echo; yes foo; } | head -n 10 > $T
expect failure cert import $T
