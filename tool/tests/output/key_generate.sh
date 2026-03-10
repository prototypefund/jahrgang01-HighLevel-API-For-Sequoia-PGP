#! /bin/bash

. common.sh

# A temp file that we can reuse.
CERT_FILE=$(mktemp)
cleanup "$CERT_FILE"

REV_FILE=$(mktemp)
cleanup "$REV_FILE"

cd artifacts

# Generate a new certificate in a file.  The key material is owned.
expect --ignore-fingerprints success \
       --overwrite key generate --without-password \
       --output $CERT_FILE --rev-cert $REV_FILE \
       --name Carol --email carol@example.org --own-key

# Generate a new certificate in a file.  The key material is shared.
expect --ignore-fingerprints success \
       --overwrite key generate --without-password \
       --output $CERT_FILE --rev-cert $REV_FILE \
       --name Carol --email carol@example.org --shared-key

# Generate a new certificate in the certificate store.  The key
# material is owned.
expect --ignore-fingerprints success \
       key generate --without-password \
       --name Carol --email carol@example.org --own-key

# Generate a new certificate in the certificate store.  The key
# material is shared.
expect --ignore-fingerprints success \
       key generate --without-password \
       --name Carol --email carol@example.org --shared-key

# Generate some keys without some subkeys
for arg in --cannot-encrypt --cannot-sign --cannot-authenticate --can-encrypt=transport --can-encrypt=storage
do
    expect --ignore-fingerprints success \
           key generate --without-password \
           --name Carol --email carol@example.org --own-key \
           $arg
done

# Vary the expiration.
for arg in 1w 1y never
do
    expect --ignore-fingerprints success \
           key generate --without-password \
           --name Carol --email carol@example.org --own-key \
           --expiration $arg
done

# Try different cipher suites.
for arg in rsa2k
do
    expect --ignore-fingerprints success \
           key generate --without-password \
           --name Carol --email carol@example.org --own-key \
           --cipher-suite $arg
done

# Use a lot of user IDs.
expect --ignore-fingerprints success \
       key generate --without-password \
       --name a --name person --name of --name many --name names \
       --email a@example.org --email person@example.org --email of@example.org \
       --userid 'many <many@example.org>' --userid 'names <names@example.org>' \
       --own-key

# And no user IDs.
expect --ignore-fingerprints success \
       key generate --without-password \
       --no-userids \
       --own-key

# Non-canonical user IDs.
expect --ignore-fingerprints failure \
       key generate --without-password \
       --userid "<foo> <bar>" \
       --own-key
expect --ignore-fingerprints success \
       key generate --without-password \
       --userid "<foo> <bar>" \
       --allow-non-canonical-userids \
       --own-key

# With a password.
PASSWORD_FILE=$(mktemp)
cleanup "$PASSWORD_FILE"
echo foobar > "$PASSWORD_FILE"

expect --ignore-fingerprints success \
       key generate --new-password-file "$PASSWORD_FILE" \
       --name Carol --email carol@example.org --shared-key
