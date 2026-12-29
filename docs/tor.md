# Publier un serveur en service .onion

Dans `/etc/tor/torrc` :

```
HiddenServiceDir /var/lib/tor/anonymous/
HiddenServicePort 80 127.0.0.1:8000
```

Faites écouter le serveur sur `127.0.0.1` uniquement, redémarrez Tor, puis lisez
l'adresse dans `/var/lib/tor/anonymous/hostname`.

## Limites
- Derrière Tor, tous les clients arrivent de `127.0.0.1` : les limites de débit
  par IP sont **partagées**. Un abuseur peut donc bloquer les autres. Ajustez
  `[rate_limit]` et activez le mot de passe serveur.
- Tor masque l'adresse réseau, pas le contenu que vous écrivez ni vos horaires.
