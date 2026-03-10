#! /bin/bash

. common.sh

# A temp file that we can reuse.
T=$(mktemp)
DEV_NULL=$(mktemp)
PAUL=$(mktemp)
echo -n paul > $PAUL
cleanup "$T" "$DEV_NULL" "$PAUL"


cd artifacts

# Test sq sign.

sign() {
    success=$1; shift
    key=$1; shift

    # Inline.
    echo foo | expect $success --overwrite sign --mode binary --signer-file $key --message --output $DEV_NULL $@
    echo foo | expect $success --overwrite sign --mode text --signer-file $key --message --output $DEV_NULL $@
    # Detached.
    echo foo | expect $success --overwrite sign --mode binary --signer-file $key --signature-file $DEV_NULL $@
    echo foo | expect $success --overwrite sign --mode text --signer-file $key --signature-file $DEV_NULL $@
}

for k in \
    keys/alice.pgp \
    keys/bob.pgp \
    keys/two-encryption-subkeys.pgp \
    keys/two-signing-subkeys.pgp
do
    sign success $k
done

sign success keys/paul.pgp --password-file $PAUL

for k in \
    keys/certification-only.pgp \
    keys/debian-cd-signing-key.pgp \
    keys/expired.pgp \
    keys/expired-subkeys.pgp \
    keys/not-born.pgp \
    keys/not-born-subkeys.pgp \
    keys/only-sha1-priv.pgp \
    keys/soft-revoked-cert.pgp \
    keys/soft-revoked.pgp \
    keys/hard-revoked.pgp
do
    sign failure $k
done
