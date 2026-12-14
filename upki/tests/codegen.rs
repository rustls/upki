use core::str::FromStr;
use std::path::PathBuf;
use std::{env, fs};

use cbindgen::{Builder, Language};

#[test]
fn generate_header() {
    let crate_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let header = crate_dir.join("upki.h");
    let old = fs::read_to_string(&header).unwrap();

    let [major, minor, patch] = [
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR"),
        env!("CARGO_PKG_VERSION_PATCH"),
    ]
    .map(|part| {
        u8::from_str(part).expect("UPKI_VERSION_NUMBER reserves one byte per version component")
    });

    Builder::new()
        .with_crate(&crate_dir)
        .with_language(Language::C)
        .with_include_guard("UPKI_H")
        .with_after_include(format!(
            "
#define UPKI_VERSION_MAJOR {major}
#define UPKI_VERSION_MINOR {minor}
#define UPKI_VERSION_PATCH {patch}

/* Header version as 0xMMmmpp00 (major, minor, patch, reserved). */
#define UPKI_VERSION_NUMBER 0x{major:02x}{minor:02x}{patch:02x}00u"
        ))
        .generate()
        .expect("unable to generate bindings")
        .write_to_file(&header);

    let new = fs::read_to_string(&header).unwrap();
    similar_asserts::assert_eq!(
        old.replace('\r', ""),
        new.replace('\r', ""),
        "Generated header file has changed. Please review the changes and update the snapshot if they are expected."
    );
}
