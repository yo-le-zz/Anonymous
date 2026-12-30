//! Le code de la carte, exécuté sur PC : pour les tests et le développement.

use std::net::TcpListener;

use anonymous_mcu::{server, Options, STACK_SIZE};

fn main() -> std::io::Result<()> {
    let address = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8000".into());
    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let options = Options {
        password: env("ANONYMOUS_PASSWORD"),
        debug_token: env("ANONYMOUS_DEBUG_TOKEN"),
        ..Options::default()
    };
    let listener = TcpListener::bind(address)?;
    std::thread::Builder::new()
        .stack_size(STACK_SIZE)
        .spawn(move || server::run(listener, options))?
        .join()
        .expect("le serveur s'est arrêté brutalement")
}
