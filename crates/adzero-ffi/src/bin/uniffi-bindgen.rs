//! Générateur des liaisons Kotlin et Swift (UniFFI), en mode bibliothèque :
//! `uniffi-bindgen generate --library libadzero_ffi.so --language kotlin --out-dir ...`

fn main() {
    uniffi::uniffi_bindgen_main()
}
