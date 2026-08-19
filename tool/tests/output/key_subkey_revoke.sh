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

# We can't use sq key subkey revoke to revoke the primary.
expect failure --overwrite \
       key subkey revoke --reason retired --message bye \
       --cert-file $CERT_FILE --key $PRIMARY --output $CERT2_FILE

# Revoke each subkey individually.
for k in $SUBKEYS
do
    expect success --overwrite \
           key subkey revoke --reason retired --message bye \
           --cert-file $CERT_FILE --key $k --output $CERT2_FILE
    # Inspect the resulting certificate as sq key subkey revoke is
    # silent.
    expect --ignore-fingerprints --once success \
           inspect $CERT2_FILE
done

# Revoke multiple subkeys at once.
for i in $(seq 2 $(echo $SUBKEYS | wc -w))
do
    echo $i:
    expect success --overwrite \
           key subkey revoke --reason retired --message bye \
           --cert-file $CERT_FILE --output $CERT2_FILE \
           $(echo $SUBKEYS | tr ' ' '\n' | head -n $i | sed 's/^/--key /')
    # Inspect the resulting certificate as sq key subkey revoke is
    # silent.
    expect --ignore-fingerprints --once success \
           inspect $CERT2_FILE
done


# Use the key store.
setup_sq key generate --without-password \
       --name Carol --email key-subkey-revoke@example.org --own-key

setup_sq --output $OUTPUT inspect --cert-email key-subkey-revoke@example.org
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

# We can't use sq key subkey revoke to revoke the primary.
expect failure \
       key subkey revoke --reason retired --message bye \
       --cert-email key-subkey-revoke@example.org --key $PRIMARY

# Revoke each subkey individually.
for k in $SUBKEYS
do
    expect success \
           key subkey revoke --reason retired --message bye \
           --cert-email key-subkey-revoke@example.org --key $k
    # Inspect the resulting certificate as sq key subkey revoke is
    # silent.
    expect --ignore-fingerprints --once success \
           inspect --cert-email key-subkey-revoke@example.org
done


# Create a second key.
setup_sq key generate --without-password \
       --name Carol --email key-subkey-revoke2@example.org --own-key

setup_sq --output $OUTPUT inspect --cert-email key-subkey-revoke2@example.org
SUBKEYS=$(awk '/Subkey: [0-9A-F*]/ { print $2 }' $OUTPUT)
if test -z "$SUBKEYS"
then
    echo "Failed to get subkeys"
    exit 1
fi

# First use a third-party revoker to revoke all of the subkeys at once.
expect success \
       key subkey revoke --reason retired --message bye \
       --revoker-email key-subkey-revoke@example.org \
       --cert-email key-subkey-revoke2@example.org \
       $(echo $SUBKEYS | tr ' ' '\n' | head -n $i | sed 's/^/--key /')
# Inspect the resulting certificate as sq key subkey revoke is
# silent.
expect --ignore-fingerprints --once success \
       inspect --cert-email key-subkey-revoke2@example.org

# Revoke all of the subkeys at once
expect success \
       key subkey revoke --reason retired --message bye \
       --cert-email key-subkey-revoke2@example.org \
       $(echo $SUBKEYS | tr ' ' '\n' | head -n $i | sed 's/^/--key /')
# Inspect the resulting certificate as sq key subkey revoke is
# silent.
expect --ignore-fingerprints --once success \
       inspect --cert-email key-subkey-revoke2@example.org
