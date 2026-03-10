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

# Add a few subkeys.
setup_sq --overwrite key subkey add \
         --can-authenticate \
         --without-password \
         --cert-file $CERT_FILE --output $CERT2_FILE
setup_sq --overwrite key subkey add \
         --can-encrypt=storage \
         --without-password \
         --cert-file $CERT2_FILE --output $CERT_FILE

# Enumerate the keys.
OUTPUT=$(mktemp)
setup_sq --output $OUTPUT inspect $CERT_FILE

PRIMARY=$(awk '/Fingerprint: [0-9A-F*]/ { print $2 }' $OUTPUT)
if test -z "$PRIMARY"
then
    echo "Failed to get primary key"
    exit 1
fi

SUBKEYS=$(awk '/Subkey: [0-9A-F*]/ { print $2 }' $OUTPUT)
if test -z "$SUBKEYS"
then
    echo "Failed to get subkeys"
    exit 1
fi

# We can use sq key subkey expire to change the primary's expiration.
expect success --overwrite \
       key subkey expire --expiration 2w \
       --cert-file $CERT_FILE --key $PRIMARY --output $CERT2_FILE

# We can't use a negative expiration.
expect failure --overwrite \
       key subkey expire --expiration -2w \
       --cert-file $CERT_FILE --key $PRIMARY --output $CERT2_FILE

# Change each subkey's expiration individually.
for k in $SUBKEYS
do
    expect success --overwrite \
           key subkey expire --expiration 3w \
           --cert-file $CERT_FILE --key $k --output $CERT2_FILE
    # Inspect the resulting certificate as sq key subkey expire is
    # silent.
    expect --ignore-fingerprints --once success \
           inspect $CERT2_FILE
done

# Change multiple subkeys' expiration at once.
for i in $(seq 2 $(echo $SUBKEYS | wc -w))
do
    echo $i:
    expect success --overwrite \
           key subkey expire --expiration 4w \
           --cert-file $CERT_FILE --output $CERT2_FILE \
           $(echo $SUBKEYS | tr ' ' '\n' | head -n $i | sed 's/^/--key /')
    # Inspect the resulting certificate as sq key subkey expire is
    # silent.
    expect --ignore-fingerprints --once success \
           inspect $CERT2_FILE
done

# Use the key store.
setup_sq key generate --without-password \
       --name Carol --email key-subkey-expire@example.org --own-key

setup_sq --output $OUTPUT inspect --cert-email key-subkey-expire@example.org
PRIMARY=$(awk '/Fingerprint: [0-9A-F*]/ { print $2 }' $OUTPUT)
if test -z "$PRIMARY"
then
    echo "Failed to get primary key"
    exit 1
fi

SUBKEYS=$(awk '/Subkey: [0-9A-F*]/ { print $2 }' $OUTPUT)
if test -z "$SUBKEYS"
then
    echo "Failed to get subkeys"
    exit 1
fi

# We can use sq key subkey expire to change the primary's expiration
# time.
expect success \
       key subkey expire --expiration 5w \
       --cert-email key-subkey-expire@example.org --key $PRIMARY

# Change each subkey's expiration individually.
for k in $SUBKEYS
do
    expect success \
           key subkey expire --expiration 5w \
           --cert-email key-subkey-expire@example.org --key $k
    # Inspect the resulting certificate as sq key subkey expire is
    # silent.
    expect --ignore-fingerprints --once success \
           inspect --cert-email key-subkey-expire@example.org
done
