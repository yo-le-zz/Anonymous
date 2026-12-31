//! HTTP et WebSocket sur `std::net`, sans fil d'exécution supplémentaire :
//! une seule boucle non bloquante, ce qui ménage la RAM d'un microcontrôleur.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tungstenite::handshake::derive_accept_key;
use tungstenite::protocol::{Role, WebSocketConfig};
use tungstenite::{Message, WebSocket};

use crate::relay::{Options, Outcome, Relay, Request};

const MAX_CONNECTIONS: usize = 8;
const MAX_HEADER: usize = 4096;
const MAX_BODY: usize = 20 * 1024;
const MAX_MLS_BODY: usize = 2 * crate::relay::MAX_MLS_BLOB + 1024;
const DEADLINE: Duration = Duration::from_secs(15);

struct Http {
    stream: TcpStream,
    input: Vec<u8>,
    output: Vec<u8>,
    written: usize,
    since: Instant,
}

enum Connection {
    Http(Http),
    /// 101 en cours d'envoi, puis bascule en WebSocket.
    Upgrade(Http, String),
    Socket(Box<WebSocket<TcpStream>>, String),
}

fn would_block(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
}

fn response(status: u16, body: &Value) -> Vec<u8> {
    let body = body.to_string();
    let mut out = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

/// Retourne la réponse à écrire ; `None` tant que la requête est incomplète.
enum Step {
    Wait,
    Answer(Vec<u8>),
    Upgrade(Vec<u8>, String),
    Publish(Vec<u8>, String, String),
}

fn process(relay: &mut Relay, input: &[u8]) -> Step {
    let mut slots = [httparse::EMPTY_HEADER; 32];
    let mut head = httparse::Request::new(&mut slots);
    let start = match head.parse(input) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) if input.len() < MAX_HEADER => return Step::Wait,
        _ => return Step::Answer(response(400, &json!({ "detail": "requête invalide." }))),
    };
    let headers: HashMap<String, &str> = head
        .headers
        .iter()
        .filter_map(|h| {
            Some((
                h.name.to_ascii_lowercase(),
                std::str::from_utf8(h.value).ok()?,
            ))
        })
        .collect();
    let length = headers
        .get("content-length")
        .map_or(Ok(0), |v| v.parse::<usize>());
    let limit = if head.path.is_some_and(|p| p.starts_with("/mls/")) {
        MAX_MLS_BODY
    } else {
        MAX_BODY
    };
    let Some(length) = length.ok().filter(|l| *l <= limit) else {
        return Step::Answer(response(
            413,
            &json!({ "detail": "requête trop volumineuse." }),
        ));
    };
    if input.len() < start + length {
        return Step::Wait;
    }

    let target = head.path.unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let request = Request {
        method: head.method.unwrap_or(""),
        path,
        query: query.split('&').filter_map(|p| p.split_once('=')).collect(),
        headers,
        body: &input[start..start + length],
    };

    if path == "/ws" {
        return upgrade(relay, &request);
    }
    match relay.handle(&request) {
        Outcome::Reply(status, body) => Step::Answer(response(status, &body)),
        Outcome::Publish(body, room, event) => {
            Step::Publish(response(200, &body), room, event.to_string())
        }
    }
}

fn upgrade(relay: &mut Relay, request: &Request) -> Step {
    let room = request.query.get("room").copied().unwrap_or("general");
    let password = request.headers.get("x-anonymous-room-password").copied();
    let denied = |status| Step::Answer(response(status, &json!({ "detail": "accès refusé." })));
    if !relay.authorized(&request.headers) {
        return denied(401);
    }
    if let Err((status, _)) = relay.room_access(room, password) {
        return denied(status);
    }
    let Some(key) = request.headers.get("sec-websocket-key") else {
        return denied(400);
    };
    let accept = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\r\n",
        derive_accept_key(key.as_bytes())
    );
    Step::Upgrade(accept.into_bytes(), room.to_owned())
}

/// Écrit ce qui peut l'être ; `true` quand tout est parti.
fn flush(http: &mut Http) -> io::Result<bool> {
    while http.written < http.output.len() {
        match http.stream.write(&http.output[http.written..]) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => http.written += n,
            Err(e) if would_block(&e) => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

pub fn run(listener: TcpListener, options: Options) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let mut relay = Relay::new(options);
    let mut connections: Vec<Connection> = Vec::new();
    relay.journal.log("serveur prêt");

    loop {
        let mut busy = false;
        if connections.len() < MAX_CONNECTIONS {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true)?;
                    connections.push(Connection::Http(Http {
                        stream,
                        input: Vec::new(),
                        output: Vec::new(),
                        written: 0,
                        since: Instant::now(),
                    }));
                    busy = true;
                }
                Err(e) if would_block(&e) => {}
                Err(_) => relay.journal.log("erreur réseau à l'acceptation"),
            }
        }

        relay.subscribed = connections
            .iter()
            .filter_map(|c| match c {
                Connection::Socket(_, room) => Some(room.clone()),
                _ => None,
            })
            .collect();

        let mut events: Vec<(String, String)> = Vec::new();
        let mut index = 0;
        while index < connections.len() {
            let connection = connections.swap_remove(index);
            if let Some(kept) = advance(&mut relay, connection, &mut events, &mut busy) {
                connections.push(kept);
                let last = connections.len() - 1;
                connections.swap(index, last);
                index += 1;
            }
        }

        for (room, event) in events {
            for connection in &mut connections {
                if let Connection::Socket(socket, subscribed) = connection {
                    if *subscribed == room {
                        // Un abonné trop lent est détecté à la lecture suivante.
                        let _ = socket.send(Message::text(event.clone()));
                    }
                }
            }
        }

        if !busy {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn advance(
    relay: &mut Relay,
    connection: Connection,
    events: &mut Vec<(String, String)>,
    busy: &mut bool,
) -> Option<Connection> {
    match connection {
        Connection::Http(mut http) => {
            if http.since.elapsed() > DEADLINE {
                return None;
            }
            if http.output.is_empty() {
                let mut chunk = [0u8; 1024];
                loop {
                    match http.stream.read(&mut chunk) {
                        Ok(0) => return None,
                        Ok(n) => http.input.extend_from_slice(&chunk[..n]),
                        Err(e) if would_block(&e) => break,
                        Err(_) => return None,
                    }
                    *busy = true;
                    if http.input.len() > MAX_HEADER + MAX_MLS_BODY {
                        return None;
                    }
                }
                match process(relay, &http.input) {
                    Step::Wait => return Some(Connection::Http(http)),
                    Step::Answer(out) => http.output = out,
                    Step::Upgrade(out, room) => {
                        http.output = out;
                        return Some(Connection::Upgrade(http, room));
                    }
                    Step::Publish(out, room, event) => {
                        http.output = out;
                        events.push((room, event));
                    }
                }
            }
            match flush(&mut http) {
                Ok(false) => Some(Connection::Http(http)),
                _ => None,
            }
        }
        Connection::Upgrade(mut http, room) => match flush(&mut http) {
            Ok(true) => {
                let config = WebSocketConfig::default()
                    .write_buffer_size(0)
                    .max_message_size(Some(4096))
                    .max_frame_size(Some(4096))
                    .max_write_buffer_size(128 * 1024);
                let socket = WebSocket::from_raw_socket(http.stream, Role::Server, Some(config));
                Some(Connection::Socket(Box::new(socket), room))
            }
            Ok(false) if http.since.elapsed() < DEADLINE => Some(Connection::Upgrade(http, room)),
            _ => None,
        },
        Connection::Socket(mut socket, room) => {
            // Les signaux « en train d'écrire » sont lus puis ignorés.
            let alive = |result: Result<(), tungstenite::Error>| match result {
                Ok(()) => true,
                Err(tungstenite::Error::Io(e)) => would_block(&e),
                Err(_) => false,
            };
            (alive(socket.read().map(drop)) && alive(socket.flush()))
                .then(|| Connection::Socket(socket, room))
        }
    }
}

#[cfg(test)]
mod fuzz {
    //! Requêtes abîmées au hasard (graine fixe, donc reproductible) : aucune
    //! ne doit faire paniquer la carte.

    use super::*;

    fn next(state: &mut u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state >> 1) as usize
    }

    #[test]
    fn mutated_requests_never_panic() {
        let seeds: [&[u8]; 4] = [
            b"POST /messages HTTP/1.1\r\nContent-Length: 40\r\n\r\n{\"protocol_version\":3,\"room\":\"a\",\"x\":1}",
            b"POST /rooms HTTP/1.1\r\nContent-Length: 36\r\n\r\n{\"name\":\"a\",\"ttl_seconds\":999999999}",
            b"GET /messages?room=a&limit=999999999999999999999 HTTP/1.1\r\n\r\n",
            b"GET /ws?room=a HTTP/1.1\r\nSec-WebSocket-Key: abc\r\n\r\n",
        ];
        let iterations: usize = std::env::var("FUZZ_ITERATIONS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(20_000);
        let mut relay = Relay::new(Options::default());
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        for round in 0..iterations {
            let mut input = seeds[round % seeds.len()].to_vec();
            for _ in 0..1 + next(&mut state) % 6 {
                let at = next(&mut state) % (input.len() + 1);
                match next(&mut state) % 4 {
                    0 if at < input.len() => input[at] = next(&mut state) as u8,
                    1 => input.truncate(at),
                    2 => input.insert(at, next(&mut state) as u8),
                    _ => input.extend_from_within(at..),
                }
                input.truncate(MAX_HEADER + MAX_MLS_BODY);
            }
            let _ = process(&mut relay, &input);
        }
    }
}
