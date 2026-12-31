# Protocole cryptographique v4

Toutes les primitives viennent d'AWS-LC (`aws-lc-rs`) et de la crate `argon2`,
exposées par le noyau Rust `rust/`. Aucune primitive maison.

## 1. Primitives

| Rôle | Algorithme |
|---|---|
| Échange de clés | X25519 **et** ML-KEM-768 (FIPS 203) |
| Signature de session | Ed25519 **et** ML-DSA-65 (FIPS 204) |
| Messages et fichiers | AES-256-GCM (ChaCha20-Poly1305 accepté) |
| Dérivation | HKDF-SHA384 |
| Mot de passe de salon | Argon2id (64 Mio, 3 passes) |

Hybride : un attaquant doit casser la partie classique **et** la partie
post-quantique. Aucun système ne peut être garanti « incassable ».

## 2. Encodage

Les octets signés ou authentifiés sont une suite de champs préfixés par leur
longueur (`common/wire.py`), précédés d'une étiquette `anonymous/v3/...`.

## 3. Salons

- `/join salon [mot_de_passe]` : clé = Argon2id(nom, mot de passe). Sans mot de
  passe, **le serveur et quiconque connaît le nom peuvent déchiffrer**. Avec un
  mot de passe, la sécurité dépend de sa robustesse : utilisez une phrase longue.
- Le serveur ne reçoit pas le mot de passe mais un **jeton** dérivé par Argon2id
  avec un autre sel. Il n'en tire pas la clé, mais peut tenter des essais hors
  ligne contre le jeton.
- `/room exchange` : clé aléatoire établie par échange hybride.
  1. `start` écrit `echange-demande.txt` ;
  2. le correspondant : `respond <fichier>` écrit `echange-reponse.txt` ;
  3. l'initiateur : `finish <fichier>`.

  Les deux comparent l'empreinte par un canal indépendant : sans cela, un
  intermédiaire peut se substituer à l'un des deux.

Secret hybride : `HKDF(ss_x25519 || ss_mlkem, sel = id d'échange,
info = étiquette || SHA-384(clé publique || chiffré))`.

## 4. Messages

`clé d'epoch = HKDF(secret, room_id, "epoch", n)`, rotation après 100 messages
ou 1 h. Nonce aléatoire de 96 bits. AAD : version, type, algorithme, `key_id`.

**Limite :** les clés d'epoch dérivent du secret de salon. La rotation limite la
quantité de données par clé mais n'apporte **pas** de confidentialité persistante :
qui obtient le secret lit tout l'historique.

## 5. Fichiers

Clé par fichier : `HKDF(clé d'epoch, sel aléatoire de 16 octets)`. Blocs de 1 Mio,
nonce = 8 octets du sel + compteur, index authentifié. Le nombre de blocs, dans
les métadonnées chiffrées, détecte la troncature.

## 6. Sessions et anti-rejeu

Chaque `/connect` crée une identité de signature en mémoire. La signature couvre
le salon et l'enveloppe ; le serveur refuse un nonce déjà vu dans la session.

**Vérification entre membres.** Le serveur relaie la clé publique et la signature
de l'auteur ; chaque destinataire les vérifie et rejette le message sinon.
L'empreinte de la clé est placée dans les données authentifiées du chiffrement :
un serveur qui ne connaît pas la clé du salon ne peut pas re-signer le message.
`/verify <numéro>` affiche cette empreinte, à comparer par un autre canal. Le
client signale un numéro qui change de clé. Le numéro affiché reste attribué par
le serveur ; l'identité vérifiable est l'empreinte.

## 7. Administration sans identité

Disponible uniquement si `[admin] password_hash` est défini. Chaque action signe
l'identifiant de session, un nonce, l'heure (±120 s) et ses paramètres. Le statut
admin n'est jamais exposé aux autres clients.

## 8. Transport

Le contenu est protégé de bout en bout, mais jetons et métadonnées dépendent de
TLS. Utilisez HTTPS (`https.md`). La protection post-quantique du transport
dépend du reverse proxy et d'OpenSSL ≥ 3.5 (groupe `X25519MLKEM768`).

## 9. Mémoire

Les clés symétriques vivent dans des pages Rust dédiées, verrouillées hors swap,
exclues des dumps et effacées à la libération. Core dumps et `ptrace` sont
désactivés (Linux). Les clés privées sont effacées par AWS-LC.

**Non couvert :** textes clairs, mots de passe saisis et copies temporaires côté
Python ne peuvent pas être effacés de façon fiable ; un attaquant root ou un
poste compromis reste hors modèle.
`rooms.json` peut être chiffré (`anonymous --set-passphrase`) : Argon2id puis
AES-256-GCM.

## 10. Groupe MLS (protocole 4)

Chaque message passe par **MLS** (RFC 9420, `mls-rs`, suite ML-KEM-768 + X25519)
puis par la clé du salon décrite plus haut.

- Le premier présent fonde le groupe ; les suivants entrent par **commit externe**,
  sans qu'un membre ait à agir. `GroupInfo` et commits sont chiffrés avec une clé
  dérivée du secret du salon : qui ne l'a pas ne peut pas entrer.
- Le relais accepte **un commit par époque** et oublie un groupe sans abonné.
- Chaque membre renouvelle ses clés après 50 messages.
- Conséquences : **on ne lit pas ce qui précède son arrivée**, ni après une
  reconnexion. C'est la confidentialité persistante.
- Fichiers : clé aléatoire par fichier, transportée dans le message MLS.
- Rien n'est écrit sur disque : l'état du groupe meurt avec le processus.

La limite décrite au §4 (pas de confidentialité persistante) est ainsi levée pour
les messages et fichiers. Détails et réserves : `audit.md`.

## 11. Compatibilité

Le protocole 4 ne parle pas aux versions précédentes.
