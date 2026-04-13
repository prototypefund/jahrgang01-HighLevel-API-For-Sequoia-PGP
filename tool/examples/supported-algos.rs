// Dump available algorithms in json format

use std::collections::HashMap;

use sequoia_openpgp as openpgp;
use openpgp::types::*;
use openpgp::cert::CipherSuite;

use json;

include!(concat!(env!("OUT_DIR"), "/cargo_cfgs.rs"));

macro_rules! list_variants {
    ( $t:ty ) => {
        {
            let mut c = json::JsonValue::new_object();
            for a in <$t>::variants() {
                c[format!("{:?}", a)] = a.is_supported().into();
            }
            c
        }
    }
}

fn main() {

    let mut summary = json::JsonValue::new_object();

    let mut ciphersuites = json::JsonValue::new_object();
    for a in CipherSuite::variants() {
        ciphersuites[format!("{:?}", a)] = a.is_supported().is_ok().into();
    }
    summary["ciphersuites"] = ciphersuites;
    summary["public_key_algos"] = list_variants!(PublicKeyAlgorithm);
    summary["ecc_algos"] = list_variants!(Curve);
    summary["symmetric_algos"] = list_variants!(SymmetricAlgorithm);
    summary["aead_algos"] = list_variants!(AEADAlgorithm);
    summary["hash_algos"] = list_variants!(HashAlgorithm);
    summary["compression_algos"] = list_variants!(CompressionAlgorithm);

    let mut cargo_values = json::JsonValue::new_object();
    for (k, v) in cargo_cfgs() {
        cargo_values[k] = v.into();
    }
    summary["_build"] = cargo_values;
    summary["_sequoia_openpgp_version"] = openpgp::VERSION.into();

    println!("{}", summary.dump());
}

