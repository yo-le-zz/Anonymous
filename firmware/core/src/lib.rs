//! Relais Anonymous (protocole 3) pour microcontrôleur.

mod relay;
mod report;
pub mod server;
mod verify;

pub use relay::{random_token, Options};

/// Pile du fil serveur. La vérification ML-DSA-65 en demande plus de 128 Kio
/// (mesuré sur PC) ; le simulateur utilise la même valeur, donc les tests la
/// surveillent.
pub const STACK_SIZE: usize = 200 * 1024;
