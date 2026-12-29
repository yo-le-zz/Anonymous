# Architecture

Deux programmes, aucun serveur central : `anonymous` (client terminal) et
`anonymous-server` (FastAPI, WebSocket, SQLite).

```
rust/src/            noyau : secret.rs (mémoire), symmetric.rs, pq.rs, harden.rs
src/anonymous/
  common/wire.py     format du protocole, partagé
  client/
    app.py           point d'entrée
    state.py         état en mémoire
    crypto.py        protocole (salons, epochs, échange, enveloppes)
    session.py       salon actif, session, envoi signé
    incoming.py      déchiffrement
    realtime.py      WebSocket
    ui.py keyboard.py text.py media.py framing.py storage.py config.py
    commands/        une famille de commandes « / » par fichier
  server/
    cli.py app.py    ligne de commande, application
    routes/          un fichier par famille d'endpoints
    access.py        limites de débit et accès aux salons
    hardening.py     taille des requêtes, en-têtes
    session.py database.py storage.py retention.py ratelimit.py ...
```

Pourquoi Rust uniquement pour le noyau : c'est là que la maîtrise de la mémoire
compte. Le reste (réseau, interface, base) reste en Python, plus simple à lire.

## Flux d'un message

1. Le client chiffre avec la clé d'epoch et signe (salon + enveloppe).
2. `POST /messages` : limite de débit, signature, accès au salon, anti-rejeu.
3. Stockage du chiffré et du numéro éphémère, puis diffusion WebSocket.
4. Les membres du salon déchiffrent ; le texte est nettoyé avant affichage.

## Étendre

- Nouvel endpoint : un routeur dans `server/routes/`, ajouté dans `app.py`.
- Nouvelle commande : `client/commands/`, puis `dispatch.py` et `state.COMMAND_HELP`.
- Changement de format signé : `common/wire.py` et `PROTOCOL_VERSION`.
