"""État partagé du client, en mémoire uniquement."""

from __future__ import annotations

import threading

from anonymous.client.crypto import EpochKeyring, KeyExchangeState, Room, SigningIdentity
from anonymous.client.storage import ClientStore

# ============================================================
# ÉTAT GLOBAL
# ============================================================

store = ClientStore()

messages: list[dict] = []
messages_lock = threading.Lock()
draw_lock = threading.Lock()

screen = None
running = True

state_lock = threading.Lock()
server_url: str | None = None
auth_token: str | None = None
current_room_name: str | None = None
current_room: Room | None = None
keyring: EpochKeyring | None = None
pending_exchange: KeyExchangeState | None = None

# Identité de session éphémère (voir docs/crypto.md, "Session éphémère
# et signature"). Régénérée à chaque `/connect` : jamais persistée,
# jamais réutilisée d'une session à l'autre.
signing_identity: SigningIdentity | None = None
session_id: str | None = None
own_anonymous_number: int | None = None
is_admin: bool = False  # jamais annoncé au serveur ni visible des autres

# Pseudos + couleurs LOCAUX pour d'autres numéros "Anonymous #XXXXXX"
# vus pendant la session en cours. JAMAIS envoyé au serveur, JAMAIS
# persisté entre sessions : puisque le numéro change à chaque
# connexion (voir docs/crypto.md), le conserver d'une session à
# l'autre étiquetterait à tort une personne différente. C'est un
# simple confort d'affichage local, valable seulement pour la
# connexion en cours.
sender_keys: dict[int, str] = {}  # numéro -> empreinte de la première clé vue
scroll = 0  # lignes remontées depuis le bas
line_count = 0
page_size = 10
prompting = False
mls = None  # canal MLS du salon actif
notify_enabled: bool | None = None  # None : valeur de client.toml
progress: dict[str, tuple[int, int]] = {}
local_nicknames: dict[int, tuple[str, str]] = {}  # numéro -> (nom, couleur)
NICKNAME_COLORS = ("cyan", "green", "yellow", "magenta", "white", "red")
NICKNAME_COLOR_PAIRS = {"cyan": 1, "green": 2, "red": 3, "yellow": 4, "magenta": 5, "white": 6}

# Réactions agrégées par message ciblé : {id_message: {emoji: nombre}}.
# Une réaction n'est JAMAIS affichée comme une ligne de discussion à
# part entière — elle est ajoutée en petit à côté du message ciblé
# (voir draw_chat), pour éviter que le fil de discussion ne se
# remplisse de lignes "😀 en réaction à #12".
reactions_by_target: dict[int, dict[str, int]] = {}
reactions_lock = threading.Lock()

EMOJI_PRESETS = [
    ("👍", "pouce en l'air"),
    ("👎", "pouce en bas"),
    ("😂", "rire"),
    ("❤️", "cœur"),
    ("😮", "surprise"),
    ("😢", "triste"),
    ("🎉", "fête"),
    ("🔥", "feu"),
]

# Suggestions de commandes affichées au-dessus de la zone de saisie
# dès que le texte tapé commence par "/" (voir draw_chat) : nom,
# gabarit d'arguments (placeholder), description courte.
COMMAND_HELP = [
    ("/connect", "<url> [mot_de_passe]", "se connecter à un serveur"),
    ("/disconnect", "", "se déconnecter"),
    ("/server", "", "état de connexion"),
    ("/join", "<salon> [mot_de_passe]", "rejoindre/créer un salon simple"),
    ("/notify", "on|off", "prévenir à l'arrivée d'un message"),
    ("/search", "<texte>", "chercher dans les messages affichés"),
    ("/verify", "[numéro]", "vérifier la clé d'un auteur"),
    ("/room", "new|join|use|leave|list|password|invite|import|exchange ...", "gérer les salons (avancé)"),
    ("/upload", "<chemin>", "envoyer un fichier chiffré"),
    ("/download", "[id]", "télécharger un fichier (dernier par défaut)"),
    ("/react", "[numéro|emoji] [id]", "réagir (dernier message par défaut)"),
    ("/reply", "[id] <texte>", "répondre (dernier message par défaut)"),
    ("/nick", "<numéro> <nom> [couleur]", "pseudo local"),
    ("/admin", "claim|reload|room-password ...", "administration éphémère"),
    ("/help", "", "liste des commandes"),
    ("/quit", "", "quitter"),
]

# Indicateurs "en train d'écrire" (voir docs/crypto.md) : numéro ->
# horodatage local (monotonic) de la dernière confirmation reçue.
# Purgé après quelques secondes sans nouvelle confirmation (voir
# draw_chat / websocket_listener_async), jamais persisté.
typing_users: dict[int, float] = {}
typing_lock = threading.Lock()
TYPING_EXPIRY_SECONDS = 6

# Signal (thread-safe) qu'un indicateur "en train d'écrire" doit être
# envoyé/arrêté au prochain passage de la boucle WebSocket — voir
# input_loop() et websocket_listener_async().
_typing_signal = threading.Event()
_typing_stop_signal = threading.Event()
_own_typing_active = False
_own_last_typing_sent = 0.0

ws_generation = 0  # incrémenté à chaque /connect ou /disconnect pour
                   # invalider proprement le thread WebSocket précédent

# ------------------------------------------------------------------
# Historique local de saisie (flèches haut/bas) — purement un confort
# d'UI, JAMAIS envoyé au serveur ni persisté entre sessions : juste la
# liste des commandes/messages déjà tapés pendant cette connexion-ci.
# ------------------------------------------------------------------
input_history: list[str] = []
MAX_INPUT_HISTORY = 200
# None = pas en train de naviguer l'historique (saisie libre). Un
# entier est l'index dans `input_history` (0 = le plus ancien montré,
# len(input_history) = "au-delà du plus récent", c.-à-d. retour au
# brouillon en cours via _history_draft).
_history_index: int | None = None
# Ce que l'utilisateur était en train de taper AVANT d'appuyer sur
# flèche haut pour la première fois — restauré si on redescend
# au-delà du message le plus récent de l'historique (comme un shell).
_history_draft: str = ""


_current_input_buffer = ""
_current_input_buffer_lock = threading.Lock()


_seen_reaction_ids: set[int] = set()
_seen_reaction_ids_lock = threading.Lock()
