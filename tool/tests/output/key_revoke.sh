#! /bin/bash

. common.sh

# A temp file that we can reuse.
CERT_FILE=$(mktemp)
cleanup "$CERT_FILE"
CERT2_FILE=$(mktemp)
cleanup "$CERT2_FILE"

REV_FILE=$(mktemp)
cleanup "$REV_FILE"

cd artifacts

# Generate a new certificate in a file.  The key material is owned.
setup_sq --overwrite key generate --without-password \
       --output $CERT_FILE --rev-cert $REV_FILE \
       --name Carol --email carol@example.org --own-key

# Revoke the certificate.
expect success --overwrite \
       key revoke --reason retired --message bye \
       --cert-file $CERT_FILE --output $CERT2_FILE
# Inspect the resulting certificate as sq key revoke is silent.
expect --ignore-fingerprints --once success \
       inspect $CERT2_FILE

# Use the key store.
setup_sq key generate --without-password \
       --name Carol --email key-revoke@example.org --own-key

# Get the certificate's fingerprint.  After we revoke it, we won't be
# able to address in by email address.
OUTPUT=$(mktemp)
setup_sq --output $OUTPUT inspect --cert-email key-revoke@example.org

PRIMARY=$(awk '/Fingerprint: [0-9A-F*]/ { print $2 }' $OUTPUT)
if test -z "$PRIMARY"
then
    echo "Failed to get primary key"
    exit 1
fi

expect success --overwrite \
       key revoke --reason retired --message bye \
       --cert-email key-revoke@example.org
# Inspect the resulting certificate as sq key revoke is silent.
expect --ignore-fingerprints --once success \
       inspect --cert $PRIMARY

# Create a second and third key.
setup_sq key generate --without-password \
       --email key-revoke2@example.org --own-key
setup_sq key generate --without-password \
       --email key-revoke3@example.org --own-key

# Get the certificate's fingerprint.  After we revoke it, we won't be
# able to address in by email address.
setup_sq --output $OUTPUT inspect --cert-email key-revoke3@example.org

PRIMARY=$(awk '/Fingerprint: [0-9A-F*]/ { print $2 }' $OUTPUT)
if test -z "$PRIMARY"
then
    echo "Failed to get primary key"
    exit 1
fi

# Use a third-party revoker.
expect success \
       key revoke --reason retired --message bye \
       --revoker-email key-revoke2@example.org \
       --cert-email key-revoke3@example.org
# Inspect the resulting certificate as sq key subkey revoke is
# silent.
expect --ignore-fingerprints --once success \
       inspect --cert $PRIMARY
