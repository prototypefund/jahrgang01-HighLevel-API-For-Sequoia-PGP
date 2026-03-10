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

# Add a name.
expect --ignore-fingerprints success \
       --overwrite \
       key userid add \
       --cert-file $CERT_FILE \
       --name name \
       --output $CERT2_FILE
# Inspect the resulting certificate as sq key userid add is silent.
expect --ignore-fingerprints success \
       inspect $CERT2_FILE

# (Don't) add an invalid name.
expect --ignore-fingerprints failure \
       --overwrite \
       key userid add \
       --cert-file $CERT_FILE \
       --name email@example.org \
       --output $CERT2_FILE

# Add an email address.
expect --ignore-fingerprints success \
       --overwrite \
       key userid add \
       --cert-file $CERT_FILE \
       --email email@example.org \
       --output $CERT2_FILE
# Inspect the resulting certificate as sq key userid add is silent.
expect --ignore-fingerprints success \
       inspect $CERT2_FILE

# (Don't) add an invalid email address.
expect --ignore-fingerprints failure \
       --overwrite \
       key userid add \
       --cert-file $CERT_FILE \
       --email email@example@org \
       --output $CERT2_FILE

# Add a User ID.
expect --ignore-fingerprints success \
       --overwrite \
       key userid add \
       --cert-file $CERT_FILE \
       --userid 'Email <email@example.org>' \
       --output $CERT2_FILE
# Inspect the resulting certificate as sq key userid add is silent.
expect --ignore-fingerprints success \
       inspect $CERT2_FILE

# Add a lot of user IDs.
expect --ignore-fingerprints success \
       --overwrite \
       key userid add \
       --cert-file $CERT_FILE \
       --name a --name person --name of --name many --name names \
       --email a@example.org --email person@example.org --email of@example.org \
       --userid 'many <many@example.org>' --userid 'names <names@example.org>' \
       --output $CERT2_FILE
# Inspect the resulting certificate as sq key userid add is silent.
expect --ignore-fingerprints success \
       inspect $CERT2_FILE

# Add a non-canonical user IDs.
expect --ignore-fingerprints failure \
       --overwrite \
       key userid add \
       --cert-file $CERT_FILE \
       --userid "<foo> <bar>" \
       --output $CERT2_FILE
expect --ignore-fingerprints success \
       --overwrite \
       key userid add \
       --cert-file $CERT_FILE \
       --allow-non-canonical-userids \
       --userid "<foo> <bar>" \
       --output $CERT2_FILE
# Inspect the resulting certificate as sq key userid add is silent.
expect --ignore-fingerprints success \
       inspect $CERT2_FILE

# Use the key store.
setup_sq key generate --without-password \
       --name Alice --email key-userid-add@example.org --own-key

# Add a name.
expect --ignore-fingerprints --once success \
       --overwrite \
       key userid add \
       --cert-email key-userid-add@example.org \
       --name name
# Inspect the resulting certificate as sq key userid add is silent.
expect --ignore-fingerprints success \
       inspect --cert-email key-userid-add@example.org

# Add an email address.
expect --ignore-fingerprints --once success \
       --overwrite \
       key userid add \
       --cert-email key-userid-add@example.org \
       --email alice@example.org
# Inspect the resulting certificate as sq key userid add is silent.
expect --ignore-fingerprints success \
       inspect --cert-email key-userid-add@example.org
