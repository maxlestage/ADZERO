//! Octets reçus par le serveur HTTP de la passerelle : aucune entrée ne doit
//! faire paniquer, et chaque réponse est du HTTP/1.1 bien formé. L'API
//! (avec un jeton connu) sert d'une entrée à l'autre.
#![no_main]

use std::sync::Mutex;

use adzero_api::{Api, new_token, serve_bytes};
use adzero_compatibility::Matrix;
use adzero_storage::Store;
use libfuzzer_sys::fuzz_target;

static API: Mutex<Option<Api>> = Mutex::new(None);

fuzz_target!(|data: &[u8]| {
    let mut slot = API.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let api = slot.take().unwrap_or_else(|| {
        let store = Store::open_in_memory().expect("base en mémoire");
        // Un jeton principal existe : sans le bon jeton, 401 ; /health, /pair
        // et les fichiers du centre de contrôle restent ouverts.
        let _ = new_token(&store);
        Api::new(store, Matrix::builtin(), None).expect("API")
    });
    let (output, api) = serve_bytes(api, data);
    *slot = Some(api);
    if !output.is_empty() {
        assert!(output.starts_with(b"HTTP/1.1 "), "réponse HTTP/1.1");
    }
});
