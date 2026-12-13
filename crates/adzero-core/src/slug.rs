//! Énumérations identifiées par un « slug » stable : le texte enregistré dans
//! la base, échangé entre appareils et accepté en ligne de commande. Un slug ne
//! change jamais une fois publié.

use thiserror::Error;

/// Un texte qui ne correspond à aucune valeur connue d'une énumération.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("« {value} » n'est pas une valeur connue de {kind} (valeurs : {expected})")]
pub struct UnknownSlug {
    /// Le nom de l'énumération.
    pub kind: &'static str,
    /// Le texte reçu.
    pub value: String,
    /// Les valeurs acceptées, séparées par des virgules.
    pub expected: String,
}

/// Déclare une énumération dont chaque variante a un slug stable, avec
/// `ALL`, `as_str`, `Display` et `FromStr`.
#[doc(hidden)]
#[macro_export]
macro_rules! slug_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident => $slug:literal ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        $vis enum $name {
            $( $(#[$vmeta])* $variant ),+
        }

        impl $name {
            /// Toutes les valeurs, dans l'ordre de déclaration.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// Le slug stable de cette valeur.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( $name::$variant => $slug ),+
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.pad(self.as_str())
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = $crate::UnknownSlug;

            fn from_str(s: &str) -> ::std::result::Result<Self, Self::Err> {
                match s {
                    $( $slug => Ok($name::$variant), )+
                    _ => Err($crate::UnknownSlug {
                        kind: stringify!($name),
                        value: s.to_owned(),
                        expected: [$($slug),+].join(", "),
                    }),
                }
            }
        }
    };
}
