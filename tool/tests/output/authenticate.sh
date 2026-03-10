#! /bin/bash

bad=0

cmp() {
    echo "=============================================="
    echo Considering sq "$@"

    t=$(date '+%Y-%m-%d %H:%M:%S')

    for verbosity in "" "-q" "-v"
    do
        echo "----------------------------------------------"
        echo "verbosity flag: $verbosity"

        faketime "$t" sq-1.3 $verbosity "$@" >/tmp/old-stdout 2>/tmp/old-stderr
        OLD_EC=$?
        faketime "$t" sq $verbosity "$@" >/tmp/new-stdout 2>/tmp/new-stderr
        NEW_EC=$?

        differences=0
        if test $OLD_EC != $NEW_EC
        then
            echo "exit codes diff (old: $OLD_EC new: $NEW_EC)"
            differences=1
        fi
        if ! diff -u /tmp/old-stdout /tmp/new-stdout
        then
            echo stdout differs.
            differences=1
        fi
        if ! diff -u /tmp/old-stderr /tmp/new-stderr
        then
            echo stderr differs.
            differences=1
        fi

        if test $differences = 1
        then
            bad=$(expr $bad + $differences)
        fi
    done
}

# All.
cmp cert list

# Some matches.
cmp cert list neal

# No match.
cmp cert list 23049isafldkjas0928i3lkjsfdf

# No match.
cmp cert list --gossip 23049isafldkjas0928i3lkjsfdf

# No match.
cmp cert list --gossip --unusable 23049isafldkjas0928i3lkjsfdf

# All with gossip.
cmp cert list --gossip

# All with gossip and unusable.
cmp cert list --gossip --unusable

# Paths for some matches.
cmp cert list --show-paths neal

# Paths for some matches.
cmp cert list --certification-network --show-paths neal

# An unusable certificate (DSA1024).
cmp cert list FFFDBD99A508A2372B26C623F5CE68EB6FF0ABF2
cmp cert list --gossip --unusable FFFDBD99A508A2372B26C623F5CE68EB6FF0ABF2


cmp pki authenticate --cert 8F17777118A33DDA9BA48E62AACB3243630052D9 --userid 'Neal H. Walfield <neal@walfield.org>'

cmp pki authenticate --cert 8F17777118A33DDA9BA48E62AACB3243630052D9 --userid 'Random'

cmp pki authenticate --cert 8F17777118A33DDA9BA48E62AACB324363000000 --userid 'Neal H. Walfield <neal@walfield.org>'

# An unusable certificate (DSA1024).
cmp pki authenticate --cert FFFDBD99A508A2372B26C623F5CE68EB6FF0ABF2 --userid 'Robert Woodcock <rcw@debian.org>'
cmp pki authenticate --cert FFFDBD99A508A2372B26C623F5CE68EB6FF0ABF2 --userid 'Wrong'


cmp pki lookup --userid 'Neal H. Walfield <neal@walfield.org>'
cmp pki lookup --show-paths --userid 'Neal H. Walfield <neal@walfield.org>'

cmp pki lookup --userid 'Random'

# Unusable
cmp pki lookup --userid 'Robert Woodcock <rcw@debian.org>'
cmp pki lookup --gossip --unusable --userid 'Robert Woodcock <rcw@debian.org>'
cmp pki lookup --show-paths --gossip --unusable --userid 'Robert Woodcock <rcw@debian.org>'

# Good.
cmp pki identify --cert  8F17777118A33DDA9BA48E62AACB3243630052D9
cmp pki identify --show-paths --cert  8F17777118A33DDA9BA48E62AACB3243630052D9
# Non-existant.
cmp pki identify --cert  8F17777118A33DDA9BA48E62AACB324363000000
# Unusable.
cmp pki identify --cert FFFDBD99A508A2372B26C623F5CE68EB6FF0ABF2
cmp pki identify --show-paths --cert  FFFDBD99A508A2372B26C623F5CE68EB6FF0ABF2


cat >/tmp/message.sig <<EOF
-----BEGIN PGP SIGNATURE-----

wsC7BAABCgBvBYJouXpqCRByI7VmeOAlKEcUAAAAAAAeACBzYWx0QG5vdGF0aW9u
cy5zZXF1b2lhLXBncC5vcmevG4wmkWJAsLzwKwE9S3kmeDyQUSUZG0e5QQOW8DId
jxYhBMA/pkEbA64SV2RhGHIjtWZ44CUoAAAToAf+JR4nsJyG8vSJ5bUCc/Wo4DB1
R2Fz2n+fxxTOEBzjEqJjgyb6LF5wfkdwZR0riRTJ5CJvMz6kbGX2Y5+tJI9uFcVp
Yt8twRr2f1jKBPYniFB27WqlVFR/3WulbCLXUa2sDzbrKWC3AZwBbXk6Zu02jy81
N5IrsyVd4V2SGgZbLqEZC8lfHerlZS4KSc+opsXGSlE7uoJ/l9F6v2PkPN5kuZ4W
48mGQJFV65KPRQdwosHyz1YGv+R4f7N2HP2a7o1nPahQ23Z7RdnSe7bO1KZbeASH
Ns6pIjTgPe2IVYcIdBF0zzq546REdD4sRXGWery6gL89ljkB/qhCGDwhOEW6Dw==
=Bi3n
-----END PGP SIGNATURE-----
EOF

echo "some text" > /tmp/message.txt

cmp download --url file:///tmp/message.txt --signature-url file:///tmp/message.sig --output -

# Reverse sig and message: it should be bad.
cmp download --url file:///tmp/message.sig --signature-url file:///tmp/message.txt --output -

# Bad signature.
echo "bad text" > /tmp/message.txt
cmp download --url file:///tmp/message.txt --signature-url file:///tmp/message.sig --output -

echo $bad tests failed.
