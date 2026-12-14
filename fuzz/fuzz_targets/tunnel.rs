//! Paquets IP lus dans le tunnel : aucun ne doit faire paniquer ; un
//! datagramme lu se reconstruit à l'identique, sens inversé.
#![no_main]

use adzero_dns::tunnel::{build_udp, parse_udp};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(datagram) = parse_udp(data) else {
        return;
    };
    let back = datagram.flow.reversed();
    if let Some(packet) = build_udp(&back, datagram.payload) {
        let again = parse_udp(&packet).expect("un paquet construit par ADZERO se relit");
        assert_eq!(again.flow, back);
        assert_eq!(again.payload, datagram.payload);
    }
});
