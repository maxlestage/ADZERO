//! Niveau de confiance d'une détection.

use std::fmt;

/// Un niveau de confiance, en pourcentage entier de 0 à 100.
///
/// La valeur est toujours valide : on ne peut pas construire une confiance de
/// 120 %.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Confidence(u8);

impl Confidence {
    /// Aucune confiance.
    pub const ZERO: Confidence = Confidence(0);
    /// Certitude : par exemple un domaine présent dans une liste de filtrage.
    pub const CERTAIN: Confidence = Confidence(100);

    /// Une confiance de `percent` %, ou `None` au-delà de 100.
    pub const fn new(percent: u8) -> Option<Confidence> {
        if percent <= 100 {
            Some(Confidence(percent))
        } else {
            None
        }
    }

    /// La valeur en pourcentage, de 0 à 100.
    pub const fn percent(self) -> u8 {
        self.0
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} %", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bornes() {
        assert_eq!(Confidence::new(0), Some(Confidence::ZERO));
        assert_eq!(Confidence::new(100), Some(Confidence::CERTAIN));
        assert_eq!(Confidence::new(101), None);
        assert_eq!(Confidence::new(87).map(Confidence::percent), Some(87));
    }

    #[test]
    fn ordre_et_affichage() {
        assert!(Confidence::new(54) < Confidence::new(99));
        assert_eq!(Confidence::CERTAIN.to_string(), "100 %");
    }
}
