#! /bin/bash
#
# Generates most of the artifacts.

set -ex

# Any files add to this will be deleted on exit.
CLEANUP=
# Automatically run at exit.
cleanup_at_exit() {
    echo "Cleaning up temporary directories"
    for d in $CLEANUP
    do
        echo "Removing $d"
        rm -rf "$d"
    done
    echo "done"
}
trap cleanup_at_exit EXIT

cleanup() {
    CLEANUP="$CLEANUP $@"
}

PASSWORD1=$(mktemp)
echo -n 1 > $PASSWORD1
PASSWORD2=$(mktemp)
echo -n 2 > $PASSWORD2
PASSWORD_PAUL=$(mktemp)
echo -n paul > $PASSWORD_PAUL
PASSWORD_PETER=$(mktemp)
echo -n peter > $PASSWORD_PETER

cleanup $T $PASSWORD1 $PASSWORD2 $PASSWORD_PAUL $PASSWORD_PETER

extract_cert() {
    stem=$1
    if test "x$stem" = x
    then
        echo "Missing file stem in call to extract_cert"
        exit 1;
    fi

    FPR=$(sq keyring list keys/$stem.pgp | awk '{ print $2; exit }')
    echo $(echo $stem | tr 'a-z -' 'A-Z__')_FPR=$FPR >> artifacts.sh

    EMAIL=$(sq keyring list keys/$stem.pgp --all-userids | awk -F '[<>]' '/@/ { print $2; exit }')
    if test "x$EMAIL" = x
    then
        echo $stem has no user ID with an email address
        exit 1
    fi
    echo $(echo $stem | tr 'a-z -' 'A-Z__')_EMAIL=\"$EMAIL\" >> artifacts.sh
}
extract_sk() {
    stem=$1
    if test "x$stem" = x
    then
        echo "Missing file stem in call to extract_sk"
        exit 1;
    fi
    shift

    SK=$(sq decrypt --dump-session-key $stem.pgp $@ 2>&1 | awk '/Session key: / { print $3 }')
    if test $(echo -n $SK | wc -c) -ne 64
    then
        echo "Failed to extract session key from $stem"
        exit 1
    fi
    echo $(echo $stem | tr 'a-z -' 'A-Z__')_SK=$SK >> artifacts.sh
}
echo "# This file is generated from generate.sh, don't modify." > artifacts.sh

## Certificates

# alice.pgp: Standard certificate, no password
sq --overwrite key generate --own-key --without-password --expiration never --email alice@example.org --name Alice --output keys/alice.pgp --rev-cert keys/alice.rev
sq --overwrite key delete --cert-file keys/alice.pgp --output keys/alice.pub
extract_cert alice

# bob.pgp: Standard certificate, no password
sq --overwrite key generate --own-key --without-password --expiration never --email bob@example.org --name Bob --output keys/bob.pgp --rev-cert keys/bob.rev
extract_cert bob

# paul.pgp: Standard certificate, password "paul"
sq --overwrite key generate --own-key --new-password-file $PASSWORD_PAUL --expiration never --email paul@example.org --name Paul --output keys/paul.pgp --rev-cert keys/paul.rev
extract_cert paul

# peter.pgp: Standard certificate, password "peter"
sq --overwrite key generate --own-key --new-password-file $PASSWORD_PETER --expiration never --email peter@example.org --name Peter --output keys/peter.pgp --rev-cert keys/peter.rev
extract_cert peter

# two-encryption-subkeys.pgp:

sq --overwrite key generate --own-key --without-password --expiration never --email two@example.org --output keys/two-encryption-subkeys.pgp --rev-cert keys/two-encryption-subkeys.rev
sq --overwrite key subkey add --can-encrypt universal --without-password --cert-file keys/two-encryption-subkeys.pgp --output keys/two-encryption-subkeys2.pgp
mv keys/two-encryption-subkeys2.pgp keys/two-encryption-subkeys.pgp
extract_cert two-encryption-subkeys

# two-signing-subkeys.pgp:

sq --overwrite key generate --own-key --without-password --expiration never --email two@example.org --output keys/two-signing-subkeys.pgp --rev-cert keys/two-signing-subkeys.rev
sq --overwrite key subkey add --can-encrypt universal --without-password --cert-file keys/two-signing-subkeys.pgp --output keys/two-signing-subkeys2.pgp
mv keys/two-signing-subkeys2.pgp keys/two-signing-subkeys.pgp
extract_cert two-signing-subkeys

# certification-only.pgp

sq --overwrite key generate --own-key --without-password --expiration never --cannot-sign --cannot-authenticate --cannot-encrypt --email certification-only@example.org --output keys/certification-only.pgp --rev-cert keys/certification-only.rev
extract_cert certification-only

# expired.pgp

sq --overwrite key generate --time -2y --own-key --without-password --expiration 1y --email expired@example.org --output keys/expired.pgp --rev-cert keys/expired.rev
extract_cert expired

# expired-subkeys.pgp

sq --time -2y --overwrite key generate --own-key --without-password --expiration never --cannot-sign --cannot-authenticate --cannot-encrypt --email expired-subkeys@example.org --output keys/expired-subkeys.pgp --rev-cert keys/expired-subkeys.rev
for arg in --can-encrypt=universal --can-sign --can-authenticate
do
    sq --overwrite --time -2y key subkey add $arg --expiration 1y --without-password --cert-file keys/expired-subkeys.pgp --output keys/expired-subkeys2.pgp
    mv keys/expired-subkeys2.pgp keys/expired-subkeys.pgp
done
extract_cert expired-subkeys

# not-born.pgp

sq --overwrite key generate --time 2100-01-01 --own-key --without-password --expiration never --email not-born@example.org --output keys/not-born.pgp --rev-cert keys/not-born.rev
extract_cert not-born

# not-born-subkeys.pgp

sq --overwrite key generate --own-key --without-password --expiration never --cannot-sign --cannot-authenticate --cannot-encrypt --email not-born-subkeys@example.org --output keys/not-born-subkeys.pgp --rev-cert keys/not-born-subkeys.rev
for arg in --can-encrypt=universal --can-sign --can-authenticate
do
    sq --overwrite --time 2100-01-01 key subkey add $arg --without-password --cert-file keys/not-born-subkeys.pgp --output keys/not-born-subkeys2.pgp
    mv keys/not-born-subkeys2.pgp keys/not-born-subkeys.pgp
done
extract_cert not-born-subkeys

# hard-revoked.pgp

sq --overwrite key generate --own-key --without-password --expiration never --email hard-revoked@example.org --output keys/hard-revoked.pgp --rev-cert keys/hard-revoked.rev
sq keyring merge keys/hard-revoked.pgp keys/hard-revoked.rev > keys/hard-revoked2.pgp
mv keys/hard-revoked2.pgp keys/hard-revoked.pgp
extract_cert hard-revoked

# soft-revoked.pgp

sq --overwrite key generate --own-key --without-password --expiration never --email soft-revoked@example.org --output keys/soft-revoked.pgp --rev-cert keys/soft-revoked.rev
sq --overwrite key revoke --reason retired --message left --cert-file keys/soft-revoked.pgp --output keys/soft-revoked2.rev
sq keyring merge keys/soft-revoked.pgp keys/soft-revoked2.rev > keys/soft-revoked2.pgp
mv keys/soft-revoked2.pgp keys/soft-revoked.pgp
extract_cert soft-revoked

## Messages

# encrypted-message-1-2.pgp:

echo foo | sq encrypt --without-signature --with-password-file $PASSWORD1 --with-password-file $PASSWORD2  > encrypted-message-1-2.pgp
extract_sk encrypted-message-1-2 --password-file $PASSWORD1

# encrypted-message-alice-bob-paul-peter-1-2.pgp:

# Encrypt to alice.pgp, bob.pgp, paul.pgp, and peter.pgp and with
# passwords "1" and "2"

echo bar | sq encrypt --without-signature --with-password-file $PASSWORD1 --with-password-file $PASSWORD2 --for-file keys/paul.pgp --password-file $PASSWORD_PAUL --for-file keys/peter.pgp --password-file $PASSWORD_PETER --for-file keys/alice.pgp --for-file keys/bob.pgp > encrypted-message-alice-bob-paul-peter-1-2.pgp
extract_sk encrypted-message-alice-bob-paul-peter-1-2 --recipient-file keys/alice.pgp

# encrypted-message-paul-peter-1-2.pgp:
#
#  Encrypt to paul.pgp, and peter.pgp and with passwords "1" and "2"

echo hello | sq encrypt --without-signature --with-password-file $PASSWORD1 --with-password-file $PASSWORD2 --for-file keys/paul.pgp --password-file $PASSWORD_PAUL --for-file keys/peter.pgp --password-file $PASSWORD_PETER  > encrypted-message-paul-peter-1-2.pgp
extract_sk encrypted-message-paul-peter-1-2 --password-file $PASSWORD1

# encrypted-message-paul-peter.pgp:
#
#   Encrypt to paul.pgp, and peter.pgp.

echo hello, world | sq encrypt --without-signature --for-file keys/paul.pgp --password-file $PASSWORD_PAUL --for-file keys/peter.pgp --password-file $PASSWORD_PETER > encrypted-message-paul-peter.pgp
extract_sk encrypted-message-paul-peter --recipient-file keys/paul.pgp --password-file $PASSWORD_PAUL

# signed-message-alice-bob.pgp
#
#   Message signed by alice and bob.

echo xyzzy | sq sign --message --signer-file keys/alice.pgp --signer-file keys/bob.pgp > signed-message-alice-bob.pgp

# signed-encrypted-bob-from-alice.pgp:
#
#   Signed by Alice, encrypted to Bob.

echo 'I love bob' | sq encrypt --for-file keys/bob.pgp --signer-file keys/alice.pgp > signed-encrypted-bob-from-alice.pgp
extract_sk signed-encrypted-bob-from-alice --recipient-file keys/bob.pgp

# signed-encrypted-bob-from-peter.pgp:
#
#   Signed by Peter, encrypted to Bob.

echo 'Alice loves you' | sq encrypt --for-file keys/bob.pgp --signer-file keys/peter.pgp --password-file $PASSWORD_PETER > signed-encrypted-bob-from-peter.pgp
extract_sk signed-encrypted-bob-from-peter --recipient-file keys/bob.pgp

# Extract bare revocation certificates.
cd keys
mkdir bare-rev
cd bare-rev
for f in ../*.rev
do
    sq packet split "$f" --output-prefix rev;  mv rev-1-Signature-Packet "$f-bare"
done
cd ..
rm -rf bare-rev
cd ..

sq packet join keys/alice.rev-bare keys/bob.rev-bare > keys/alice-bob.rev-bare
