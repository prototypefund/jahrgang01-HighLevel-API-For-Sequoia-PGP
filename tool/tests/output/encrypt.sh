#! /bin/bash

. common.sh

# A temp file that we can reuse.
T=$(mktemp)

PASSWORD1=$(mktemp)
echo -n 1 > $PASSWORD1
PASSWORD2=$(mktemp)
echo -n 2 > $PASSWORD2

OUTPUT=$(mktemp)

cleanup "$T" "$PASSWORD1" "$PASSWORD2" "$OUTPUT"

cd artifacts

for file in keys/alice.pgp \
    keys/alice.pub \
    keys/paul.pgp
do
    echo foo | expect success encrypt --without-signature --for-file $file --overwrite --output $OUTPUT
done

for file in keys/certification-only.pgp \
    keys/expired.pgp \
    keys/expired-subkeys.pgp \
    keys/not-born.pgp \
    keys/not-born-subkeys.pgp \
    keys/hard-revoked.pgp \
    keys/only-sha1-priv.pgp \
    keys/soft-revoked-cert.pgp \
    keys/soft-revoked.pgp
do
    echo foo | expect failure encrypt --without-signature --for-file $file --overwrite --output $OUTPUT
done

# Use an expired key.
echo foo | expect success encrypt --without-signature --use-expired-subkey --for-file keys/expired.pgp --overwrite --output $OUTPUT

# Multiple recipients.
echo foo | expect success encrypt --without-signature --for-file keys/alice.pgp --for-file keys/bob.pgp --overwrite --output $OUTPUT
echo foo | expect failure encrypt --without-signature --for-file keys/alice.pgp --for-file keys/expired.pgp --overwrite --output $OUTPUT
echo foo | expect failure encrypt --without-signature --for-file keys/soft-revoked.pgp --for-file keys/expired.pgp --overwrite --output $OUTPUT


echo foo | expect success encrypt --without-signature --for-file keys/alice.pgp --for-file keys/alice.pgp --with-password-file $PASSWORD1 --overwrite --output $OUTPUT

setup_sq key import keys/alice.pgp \
    keys/bob.pgp \
    keys/paul.pgp \
    keys/peter.pgp \
    keys/certification-only.pgp \
    keys/expired.pgp \
    keys/expired-subkeys.pgp \
    keys/not-born.pgp \
    keys/not-born-subkeys.pgp \
    keys/hard-revoked.pgp \
    keys/only-sha1-priv.pgp \
    keys/soft-revoked-cert.pgp \
    keys/soft-revoked.pgp

echo foo | expect success encrypt --without-signature --for $ALICE_FPR --overwrite --output $OUTPUT
echo foo | expect success encrypt --without-signature --for $BOB_FPR --overwrite --output $OUTPUT
echo foo | expect success encrypt --without-signature --for $PAUL_FPR --overwrite --output $OUTPUT
echo foo | expect success encrypt --without-signature --for $PETER_FPR --overwrite --output $OUTPUT
echo foo | expect failure encrypt --without-signature --for $TWO_ENCRYPTION_SUBKEYS_FPR --overwrite --output $OUTPUT
echo foo | expect failure encrypt --without-signature --for $CERTIFICATION_ONLY_FPR --overwrite --output $OUTPUT
echo foo | expect failure encrypt --without-signature --for $EXPIRED_FPR --overwrite --output $OUTPUT
echo foo | expect failure encrypt --without-signature --for $EXPIRED_SUBKEYS_FPR --overwrite --output $OUTPUT
echo foo | expect failure encrypt --without-signature --for $NOT_BORN_FPR --overwrite --output $OUTPUT
echo foo | expect failure encrypt --without-signature --for $NOT_BORN_SUBKEYS_FPR --overwrite --output $OUTPUT
echo foo | expect failure encrypt --without-signature --for $HARD_REVOKED_FPR --overwrite --output $OUTPUT
echo foo | expect failure encrypt --without-signature --for $SOFT_REVOKED_FPR --overwrite --output $OUTPUT
