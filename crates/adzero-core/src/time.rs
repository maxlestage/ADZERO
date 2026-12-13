//! Dates, en secondes depuis l'époque Unix.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Une date, en secondes depuis le 1er janvier 1970 (UTC).
pub type UnixSeconds = i64;

/// Une journée entière.
pub const DAY: UnixSeconds = 86_400;

/// La date actuelle.
pub fn now() -> UnixSeconds {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
        .try_into()
        .unwrap_or(UnixSeconds::MAX)
}

/// Le numéro du jour (UTC) qui contient la date `at`.
pub const fn day_of(at: UnixSeconds) -> i64 {
    at.div_euclid(DAY)
}

/// Une durée lisible : « 45 s », « 3 min 20 s », « 2 h 05 min ».
pub fn format_duration(duration: Duration) -> String {
    let total = duration.as_secs();
    let (hours, minutes, seconds) = (total / 3600, (total % 3600) / 60, total % 60);
    if hours > 0 {
        format!("{hours} h {minutes:02} min")
    } else if minutes > 0 {
        format!("{minutes} min {seconds:02} s")
    } else {
        format!("{seconds} s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jours() {
        assert_eq!(day_of(0), 0);
        assert_eq!(day_of(DAY - 1), 0);
        assert_eq!(day_of(DAY), 1);
        assert_eq!(day_of(-1), -1);
        assert!(now() > 1_700_000_000);
    }

    #[test]
    fn durees() {
        assert_eq!(format_duration(Duration::from_secs(45)), "45 s");
        assert_eq!(format_duration(Duration::from_secs(200)), "3 min 20 s");
        assert_eq!(format_duration(Duration::from_secs(7500)), "2 h 05 min");
    }
}
