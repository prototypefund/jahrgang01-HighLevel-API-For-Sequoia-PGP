#! /bin/bash

. common.sh

# A temp file that we can reuse.
CERT_FILE=$(mktemp)
cleanup "$CERT_FILE"
CERT2_FILE=$(mktemp)
cleanup "$CERT2_FILE"
CERT3_FILE=$(mktemp)
cleanup "$CERT3_FILE"

REV_FILE=$(mktemp)
cleanup "$REV_FILE"

cd artifacts

# Generate a new certificate in a file.
setup_sq --overwrite key generate --without-password \
       --output $CERT_FILE --rev-cert $REV_FILE \
       --name Carol --email carol@example.org --own-key

# Add a user ID and then revoke it.

setup_sq --overwrite \
         key userid add --name someone \
         --cert-file $CERT_FILE --output $CERT2_FILE

expect success --overwrite \
       key userid revoke \
       --reason retired --message bye \
       --userid someone \
       --cert-file $CERT2_FILE --output $CERT3_FILE
# Inspect the resulting certificate as sq key userid revoke is silent.
expect --ignore-fingerprints --once success --overwrite \
       inspect --cert-file $CERT3_FILE

# Revoke it a second time.
expect success --overwrite \
       key userid revoke \
       --reason retired --message really \
       --userid someone \
       --cert-file $CERT2_FILE --output $CERT3_FILE
# Inspect the resulting certificate as sq key userid revoke is silent.
expect --ignore-fingerprints --once success --overwrite \
       inspect --cert-file $CERT3_FILE


# Revoke a non-self signed user ID.
expect failure --overwrite \
       key userid revoke \
       --reason retired --message bye \
       --userid foo \
       --cert-file $CERT2_FILE --output $CERT3_FILE

expect success --overwrite \
       key userid revoke \
       --reason retired --message bye \
       --add-userid foo \
       --cert-file $CERT2_FILE --output $CERT3_FILE
# Inspect the resulting certificate as sq key userid revoke is silent.
expect --ignore-fingerprints --once success --overwrite \
       inspect --cert-file $CERT3_FILE



# Do it on the key store.
setup_sq key generate --without-password \
       --name Carol --email key-userid-revoke@example.org --own-key

# Add a user ID and then revoke it.

setup_sq key userid add --name someone \
         --cert-email key-userid-revoke@example.org

expect success \
       key userid revoke \
       --reason retired --message bye \
       --userid someone \
       --cert-email key-userid-revoke@example.org
# Inspect the resulting certificate as sq key userid revoke is silent.
expect --ignore-fingerprints --once success --overwrite \
       inspect --cert-email key-userid-revoke@example.org


# Revoke a user ID that is not self-signed.
expect failure \
       key userid revoke \
       --reason retired --message bye \
       --userid foo \
       --cert-email key-userid-revoke@example.org
expect success \
       key userid revoke \
       --reason retired --message bye \
       --add-userid foo \
       --cert-email key-userid-revoke@example.org
# Inspect the resulting certificate as sq key userid revoke is silent.
expect --ignore-fingerprints --once success \
       inspect --cert-email key-userid-revoke@example.org


# Use a revoker.
setup_sq key import keys/alice.pgp
expect success \
       key userid revoke \
       --revoker $ALICE_FPR \
       --reason retired --message bye \
       --add-userid bar \
       --cert-email key-userid-revoke@example.org
expect --ignore-fingerprints --once success --overwrite \
       inspect --cert-email key-userid-revoke@example.org
