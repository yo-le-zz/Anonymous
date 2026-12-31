//! Logique du relais : sessions, salons et messages, entièrement en mémoire.
//! Aucune entrée-sortie ici : `server.rs` s'en charge.

use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha384};

use crate::report::Journal;
use crate::verify;

pub const PROTOCOL_VERSION: u64 = 4;
const MAX_SESSIONS: usize = 16;
const MAX_NONCES: usize = 256; // au-delà, le client doit renouveler sa session
const MAX_ROOMS: usize = 8;
const MAX_TOKENS: usize = 16;
pub const MAX_CIPHERTEXT: usize = 8000;
const MESSAGES_PER_MINUTE: usize = 120;
const KEPT_COMMITS: usize = 8;
/// Environ quinze membres par salon.
pub const MAX_MLS_BLOB: usize = 64 * 1024;
const GROUP_IDLE: Duration = Duration::from_secs(30);

type Reply = (u16, Value);

#[derive(Default, Clone)]
pub struct Options {
    /// Mot de passe serveur ; `None` : accès libre.
    pub password: Option<String>,
    /// Jeton de `GET /debug/report` ; `None` : rapport désactivé.
    pub debug_token: Option<String>,
    pub max_messages: usize,
    /// Note de démarrage (ex. cause du dernier redémarrage).
    pub boot_note: Option<String>,
    /// Mémoire libre en octets, fournie par la carte.
    pub free_memory: Option<fn() -> u32>,
}

struct Session {
    id: String,
    number: u32,
    public: Rc<[u8]>,
    public_b64: Rc<str>,
    nonces: HashSet<String>,
}

#[derive(Default)]
struct Room {
    password: Option<[u8; 48]>,
    ttl: Option<Duration>,
    sequence: u64,
}

struct Group {
    generation: String,
    epoch: u64,
    group_info: String,
    commits: VecDeque<(u64, String)>,
    touched: Instant,
}

struct Stored {
    room: String,
    expires: Option<Instant>,
    body: Value,
}

pub struct Relay {
    options: Options,
    sessions: VecDeque<Session>,
    rooms: HashMap<String, Room>,
    messages: VecDeque<Stored>,
    groups: HashMap<String, Group>,
    /// Salons ayant au moins un abonné, tenu à jour par `server.rs`.
    pub subscribed: HashSet<String>,
    tokens: VecDeque<String>,
    recent: VecDeque<Instant>,
    failures: VecDeque<Instant>,
    next_id: u64,
    pub journal: Journal,
}

/// Requête HTTP déjà analysée.
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: HashMap<&'a str, &'a str>,
    pub headers: HashMap<String, &'a str>,
    pub body: &'a [u8],
}

pub enum Outcome {
    Reply(u16, Value),
    /// Réponse, plus un événement à diffuser aux abonnés du salon.
    Publish(Value, String, Value),
}

fn fail(status: u16, detail: &str) -> Reply {
    (status, json!({ "detail": detail }))
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    // Sans aléa fiable, mieux vaut s'arrêter (la carte redémarre).
    getrandom::fill(&mut out).expect("générateur aléatoire indisponible");
    out
}

pub fn random_token() -> String {
    B64.encode(random::<24>())
}

fn hash(secret: &str) -> [u8; 48] {
    Sha384::digest(secret.as_bytes()).into()
}

/// Comparaison sans sortie anticipée.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn valid_room(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn within(window: &mut VecDeque<Instant>, limit: usize) -> bool {
    let minute = Duration::from_secs(60);
    while window.front().is_some_and(|t| t.elapsed() > minute) {
        window.pop_front();
    }
    window.len() < limit
}

impl Relay {
    pub fn new(mut options: Options) -> Self {
        if options.max_messages == 0 {
            options.max_messages = 64;
        }
        let mut journal = Journal::default();
        if let Some(note) = &options.boot_note {
            journal.log(note);
        }
        Self {
            options,
            sessions: VecDeque::new(),
            rooms: HashMap::new(),
            messages: VecDeque::new(),
            groups: HashMap::new(),
            subscribed: HashSet::new(),
            tokens: VecDeque::new(),
            recent: VecDeque::new(),
            failures: VecDeque::new(),
            next_id: 0,
            journal,
        }
    }

    pub fn authorized(&self, headers: &HashMap<String, &str>) -> bool {
        if self.options.password.is_none() {
            return true;
        }
        headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|token| {
                self.tokens
                    .iter()
                    .any(|t| same(t.as_bytes(), token.as_bytes()))
            })
    }

    /// Vérifie le jeton d'un salon, avec limite d'essais ratés.
    pub fn room_access(&mut self, name: &str, password: Option<&str>) -> Result<(), Reply> {
        if !valid_room(name) {
            return Err(fail(422, "nom de salon invalide."));
        }
        let Some(expected) = self.rooms.get(name).and_then(|r| r.password) else {
            return Ok(());
        };
        if !within(&mut self.failures, 10) {
            return Err(fail(429, "trop d'essais ratés, patientez."));
        }
        if password.is_some_and(|p| same(&hash(p), &expected)) {
            return Ok(());
        }
        self.failures.push_back(Instant::now());
        self.journal.log("accès à un salon refusé");
        Err(fail(401, "mot de passe de salon requis ou invalide."))
    }

    fn purge(&mut self) {
        let now = Instant::now();
        self.messages.retain(|m| m.expires.is_none_or(|e| e > now));
    }

    pub fn handle(&mut self, request: &Request) -> Outcome {
        match self.route(request) {
            Ok(outcome) => outcome,
            Err((status, body)) => Outcome::Reply(status, body),
        }
    }

    fn route(&mut self, request: &Request) -> Result<Outcome, Reply> {
        let ok = |body: Value| Ok(Outcome::Reply(200, body));
        match (request.method, request.path) {
            ("GET", "/health") => return ok(json!({ "status": "ok" })),
            ("GET", "/server-info") => return ok(self.server_info()),
            ("POST", "/auth/login") => return self.login(request),
            ("GET", "/debug/report") => return self.debug_report(request),
            _ => {}
        }
        if !self.authorized(&request.headers) {
            return Err(fail(401, "authentification requise."));
        }
        match (request.method, request.path) {
            ("POST", "/session") => self.create_session(request),
            ("GET", "/rooms") => Ok(Outcome::Reply(200, self.list_rooms())),
            ("POST", "/rooms") => self.create_room(request),
            ("POST", "/messages") => self.post_message(request),
            ("GET", "/messages") => self.history(request),
            ("GET", path) if path.starts_with("/mls/") => self.read_group(request, &path[5..]),
            ("POST", path) if path.starts_with("/mls/") => self.publish_group(request, &path[5..]),
            (_, path) if path.starts_with("/files") || path.starts_with("/uploads") => {
                Err(fail(403, "les fichiers sont désactivés sur ce serveur."))
            }
            (_, path) if path.starts_with("/admin") => {
                Err(fail(403, "administration désactivée sur ce serveur."))
            }
            _ => Err(fail(404, "introuvable.")),
        }
    }

    fn server_info(&self) -> Value {
        json!({
            "protocol_version": PROTOCOL_VERSION,
            "server_version": env!("CARGO_PKG_VERSION"),
            "auth_required": self.options.password.is_some(),
            "max_message_size": MAX_CIPHERTEXT,
            "max_file_size": 0,
            "files_enabled": false,
            "e2ee": true,
            "admin_password_required": false,
            "features": {},
        })
    }

    fn login(&mut self, request: &Request) -> Result<Outcome, Reply> {
        let Some(expected) = self.options.password.clone() else {
            return Err(fail(404, "aucun mot de passe sur ce serveur."));
        };
        if !within(&mut self.failures, 10) {
            return Err(fail(429, "trop d'essais ratés, patientez."));
        }
        let body = parse(request.body)?;
        if !same(&hash(text(&body, "password")?), &hash(&expected)) {
            self.failures.push_back(Instant::now());
            self.journal.log("connexion refusée");
            return Err(fail(401, "mot de passe incorrect."));
        }
        if self.tokens.len() >= MAX_TOKENS {
            self.tokens.pop_front();
        }
        let token = random_token();
        self.tokens.push_back(token.clone());
        Ok(Outcome::Reply(200, json!({ "token": token })))
    }

    fn debug_report(&mut self, request: &Request) -> Result<Outcome, Reply> {
        let Some(expected) = &self.options.debug_token else {
            return Err(fail(404, "introuvable."));
        };
        let given = request.headers.get("x-debug-token").copied().unwrap_or("");
        if !same(&hash(given), &hash(expected)) {
            return Err(fail(401, "jeton de diagnostic invalide."));
        }
        Ok(Outcome::Reply(
            200,
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "uptime_seconds": self.journal.uptime(),
                "sessions": self.sessions.len(),
                "rooms": self.rooms.len(),
                "messages": self.messages.len(),
                "free_memory": self.options.free_memory.map(|read| read()),
                "log": self.journal.lines().collect::<Vec<_>>(),
            }),
        ))
    }

    fn create_session(&mut self, request: &Request) -> Result<Outcome, Reply> {
        let body = parse(request.body)?;
        let public = decode(text(&body, "public_key")?)?;
        if public.len() != verify::PUBLIC_LEN {
            return Err(fail(422, "clé publique invalide."));
        }
        if self.sessions.len() >= MAX_SESSIONS {
            self.sessions.pop_front(); // la plus ancienne se reconnectera
        }
        let number = loop {
            let n = 100_000 + u32::from_le_bytes(random()) % 900_000;
            if self.sessions.iter().all(|s| s.number != n) {
                break n;
            }
        };
        let id = random_token();
        self.sessions.push_back(Session {
            id: id.clone(),
            number,
            public_b64: B64.encode(&public).into(),
            public: public.into(),
            nonces: HashSet::new(),
        });
        self.journal.log("session créée");
        Ok(Outcome::Reply(
            200,
            json!({ "session_id": id, "anonymous_number": number, "expires_in": 86400 }),
        ))
    }

    fn list_rooms(&self) -> Value {
        let rooms: Vec<Value> = self
            .rooms
            .iter()
            .map(|(name, room)| json!({ "name": name, "has_password": room.password.is_some() }))
            .collect();
        json!({ "enabled": true, "rooms": rooms })
    }

    fn create_room(&mut self, request: &Request) -> Result<Outcome, Reply> {
        let body = parse(request.body)?;
        let name = text(&body, "name")?;
        if !valid_room(name) {
            return Err(fail(422, "nom de salon invalide."));
        }
        if self.rooms.contains_key(name) {
            return Err(fail(409, "ce salon existe déjà."));
        }
        if self.rooms.len() >= MAX_ROOMS {
            return Err(fail(403, "nombre maximal de salons atteint."));
        }
        let password = body["password"].as_str().map(hash);
        let ttl = body["ttl_seconds"]
            .as_u64()
            .map(|s| Duration::from_secs(s.clamp(60, 31_536_000)));
        let has_password = password.is_some();
        self.rooms.insert(
            name.to_owned(),
            Room {
                password,
                ttl,
                sequence: 0,
            },
        );
        Ok(Outcome::Reply(
            200,
            json!({ "name": name, "has_password": has_password }),
        ))
    }

    fn post_message(&mut self, request: &Request) -> Result<Outcome, Reply> {
        if !within(&mut self.recent, MESSAGES_PER_MINUTE) {
            return Err(fail(429, "trop de messages, ralentissez."));
        }
        self.recent.push_back(Instant::now());

        let body = parse(request.body)?;
        let [type_, algorithm, key_id, nonce, ciphertext, room, session_id, signature] = [
            "type",
            "algorithm",
            "key_id",
            "nonce",
            "ciphertext",
            "room",
            "session_id",
            "signature",
        ]
        .map(|field| text(&body, field));
        let (type_, algorithm, key_id) = (type_?, algorithm?, key_id?);
        let (nonce, ciphertext, room) = (nonce?, ciphertext?, room?);
        let (session_id, signature) = (session_id?, signature?);

        if body["protocol_version"].as_u64() != Some(PROTOCOL_VERSION)
            || !["msg", "file", "kx", "reaction"].contains(&type_)
            || !["AES-256-GCM", "ChaCha20-Poly1305"].contains(&algorithm)
            || key_id.len() > 128
            || nonce.len() > 32
            || ciphertext.is_empty()
            || ciphertext.len() > MAX_CIPHERTEXT
        {
            return Err(fail(422, "enveloppe invalide."));
        }

        let index = self
            .sessions
            .iter()
            .position(|s| s.id == session_id)
            .ok_or_else(|| fail(401, "session inconnue ou expirée."))?;
        let signed = verify::encode_fields(&[
            "anonymous/v4/message",
            room,
            "4",
            type_,
            algorithm,
            key_id,
            nonce,
            ciphertext,
        ]);
        if !verify::verify(&self.sessions[index].public, &signed, &decode(signature)?) {
            self.journal.log("signature refusée");
            return Err(fail(401, "signature invalide."));
        }

        self.room_access(room, body["room_password"].as_str())?;
        if !self.rooms.contains_key(room) {
            if self.rooms.len() >= MAX_ROOMS {
                return Err(fail(403, "nombre maximal de salons atteint."));
            }
            self.rooms.insert(room.to_owned(), Room::default());
        }

        let session = &mut self.sessions[index];
        if session.nonces.len() >= MAX_NONCES {
            self.sessions.remove(index);
            return Err(fail(401, "session à renouveler."));
        }
        if !session.nonces.insert(nonce.to_owned()) {
            return Err(fail(409, "message déjà reçu."));
        }
        let (number, sender_key) = (session.number, session.public_b64.clone());

        let entry = self.rooms.get_mut(room).expect("salon créé ci-dessus");
        entry.sequence += 1;
        self.next_id += 1;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64());
        let message = json!({
            "id": self.next_id, "protocol_version": PROTOCOL_VERSION, "type": type_,
            "algorithm": algorithm, "key_id": key_id, "nonce": nonce, "ciphertext": ciphertext,
            "created_at": now, "anonymous_number": number, "room": room,
            "room_seq": entry.sequence, "sender_key": &*sender_key, "signature": signature,
            "signed_room": room, "expires_at": Value::Null,
        });
        let expires = entry.ttl.map(|ttl| Instant::now() + ttl);

        self.purge();
        while self.messages.len() >= self.options.max_messages {
            self.messages.pop_front();
        }
        self.messages.push_back(Stored {
            room: room.to_owned(),
            expires,
            body: message.clone(),
        });
        let event = json!({ "type": "message_created", "envelope": &message });
        Ok(Outcome::Publish(message, room.to_owned(), event))
    }

    fn live_group(&mut self, room: &str) -> Option<&mut Group> {
        let idle = self
            .groups
            .get(room)
            .is_some_and(|g| g.touched.elapsed() > GROUP_IDLE);
        if idle && !self.subscribed.contains(room) {
            self.groups.remove(room);
        }
        self.groups.get_mut(room)
    }

    fn read_group(&mut self, request: &Request, room: &str) -> Result<Outcome, Reply> {
        self.room_access(
            room,
            request.headers.get("x-anonymous-room-password").copied(),
        )?;
        let since = request
            .query
            .get("since")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let Some(group) = self.live_group(room) else {
            return Ok(Outcome::Reply(200, json!({ "generation": null })));
        };
        let commits: Vec<Value> = group
            .commits
            .iter()
            .filter(|(epoch, _)| *epoch > since)
            .map(|(epoch, data)| json!({ "epoch": epoch, "data": data }))
            .collect();
        Ok(Outcome::Reply(
            200,
            json!({ "generation": group.generation, "epoch": group.epoch,
                    "group_info": group.group_info, "commits": commits }),
        ))
    }

    /// Un seul commit accepté par époque : le relais ordonne, sans rien lire.
    fn publish_group(&mut self, request: &Request, room: &str) -> Result<Outcome, Reply> {
        self.room_access(
            room,
            request.headers.get("x-anonymous-room-password").copied(),
        )?;
        let body = parse(request.body)?;
        let session = text(&body, "session_id")?;
        if !self.sessions.iter().any(|s| s.id == session) {
            return Err(fail(401, "session inconnue ou expirée."));
        }
        let generation = text(&body, "generation")?;
        let group_info = text(&body, "group_info")?;
        let commit = body["commit"].as_str().unwrap_or("");
        let epoch = body["epoch"]
            .as_u64()
            .ok_or_else(|| fail(422, "époque manquante."))?;
        if generation.len() != 32 || group_info.len() > MAX_MLS_BLOB || commit.len() > MAX_MLS_BLOB
        {
            return Err(fail(413, "groupe trop grand pour ce relais."));
        }

        let full = self.groups.len() >= MAX_ROOMS;
        match self.live_group(room) {
            None if epoch == 0 && commit.is_empty() => {
                if full {
                    return Err(fail(503, "trop de groupes actifs."));
                }
                let group = Group {
                    generation: generation.to_owned(),
                    epoch: 0,
                    group_info: group_info.to_owned(),
                    commits: VecDeque::new(),
                    touched: Instant::now(),
                };
                self.groups.insert(room.to_owned(), group);
            }
            Some(group)
                if !commit.is_empty()
                    && group.generation == generation
                    && epoch == group.epoch + 1 =>
            {
                group.epoch = epoch;
                group.group_info = group_info.to_owned();
                group.touched = Instant::now();
                if group.commits.len() >= KEPT_COMMITS {
                    group.commits.pop_front();
                }
                group.commits.push_back((epoch, commit.to_owned()));
            }
            _ => return Err(fail(409, "le groupe a changé.")),
        }
        Ok(Outcome::Publish(
            json!({ "epoch": epoch }),
            room.to_owned(),
            json!({ "type": "mls", "epoch": epoch }),
        ))
    }

    fn history(&mut self, request: &Request) -> Result<Outcome, Reply> {
        let room = request.query.get("room").copied().unwrap_or("general");
        self.room_access(
            room,
            request.headers.get("x-anonymous-room-password").copied(),
        )?;
        self.purge();
        let limit = request
            .query
            .get("limit")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(50)
            .min(50);
        let mut found: Vec<&Value> = self
            .messages
            .iter()
            .rev()
            .filter(|m| m.room == room)
            .take(limit)
            .map(|m| &m.body)
            .collect();
        found.reverse();
        Ok(Outcome::Reply(200, json!({ "messages": found })))
    }
}

fn parse(body: &[u8]) -> Result<Value, Reply> {
    serde_json::from_slice(body).map_err(|_| fail(422, "JSON invalide."))
}

fn text<'a>(body: &'a Value, field: &str) -> Result<&'a str, Reply> {
    body[field]
        .as_str()
        .ok_or_else(|| fail(422, "champ manquant."))
}

fn decode(value: &str) -> Result<Vec<u8>, Reply> {
    B64.decode(value)
        .map_err(|_| fail(422, "encodage invalide."))
}
