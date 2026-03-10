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

# Don't specify any capabilities.
expect --ignore-fingerprints failure \
       --overwrite key subkey add --without-password \
       --cert-file $CERT_FILE --output $CERT2_FILE

# Add different kinds of subkeys.
for arg in --can-sign --can-authenticate --can-encrypt=storage  --can-encrypt=transport  --can-encrypt=universal
do
    expect --ignore-fingerprints success \
           --overwrite key subkey add --without-password \
           --cert-file $CERT_FILE --output $CERT2_FILE \
           $arg
    # Inspect the resulting certificate as sq key subkey add is
    # silent.
    expect --ignore-fingerprints --once success \
           inspect $CERT2_FILE
done

# Set an expiration.
for arg in never 1y 1w
do
    expect --ignore-fingerprints success \
           --overwrite key subkey add --without-password \
           --cert-file $CERT_FILE --output $CERT2_FILE \
           --can-sign --expiration $arg
    # Inspect the resulting certificate as sq key subkey add is
    # silent.
    expect --ignore-fingerprints --once success \
           inspect $CERT2_FILE
done

# With a password.
PASSWORD_FILE=$(mktemp)
cleanup "$PASSWORD_FILE"
echo foobar > "$PASSWORD_FILE"

expect --ignore-fingerprints success \
       --overwrite key subkey add --new-password-file $PASSWORD_FILE \
       --cert-file $CERT_FILE --output $CERT2_FILE \
       --can-sign
# Inspect the resulting certificate as sq key subkey add is silent.
expect --ignore-fingerprints success \
       inspect $CERT2_FILE


# Use the key store.
setup_sq key generate --without-password \
       --name Alice --email key-subkey-add@example.org --own-key

# Add different kinds of subkeys.
for arg in --can-sign --can-authenticate --can-encrypt=storage  --can-encrypt=transport  --can-encrypt=universal
do
    expect --ignore-fingerprints --once success \
           key subkey add --without-password \
           --cert-email key-subkey-add@example.org \
           $arg
    # Inspect the resulting certificate as sq key subkey add is
    # silent.
    expect --ignore-fingerprints success \
           inspect --cert-email key-subkey-add@example.org
done
