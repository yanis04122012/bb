# Serveur calcul.com — comptes, sauvegarde en ligne, classements mondiaux

Serveur **sans aucune dépendance** : Node.js seul suffit.

## Lancer le serveur

```bash
node server.js              # port 3000 par défaut
PORT=8080 node server.js    # autre port
```

La base de données est créée automatiquement dans `data/db.json`.

## Connecter le jeu

Dans le jeu : **Paramètres → Compte en ligne**.
- Mets l'URL du serveur (ex : `http://localhost:3000` ou l'URL de ton hébergeur).
- Ton **pseudo** du profil sert de nom de compte, ajoute un **code PIN** (4 à 8 chiffres).
- **Créer** pour créer le compte, **Connecter** pour retrouver ta sauvegarde,
  **Sync** pour envoyer/récupérer, **Quitter** pour te déconnecter.

Une fois connecté, la sauvegarde part automatiquement sur le serveur (au plus
toutes les 8 secondes) et chaque record alimente le classement mondial.

## Routes de l'API

| Méthode | Route | Description |
|---|---|---|
| GET | `/health` | État du serveur |
| POST | `/api/register` | `{pseudo, pin}` → `{token}` |
| POST | `/api/login` | `{pseudo, pin}` → `{token, save}` |
| POST | `/api/save` | En-tête `Authorization: Bearer <token>`, corps `{save}` |
| GET | `/api/save` | `Authorization: Bearer <token>` → `{save}` |
| POST | `/api/score` | `Bearer <token>`, corps `{mode, value, meta}` (modes : auto, circuit, lap, aventure) |
| GET | `/api/leaderboard?mode=auto&top=10` | Top joueurs d'un mode |
| GET | `/api/profile?pseudo=yanis` | Profil public d'un joueur (avatar, niveau, succès, records) |

## Mettre en ligne (gratuit)

1. **Render / Railway** : crée un service "Web Service", pointe vers ce dépôt,
   commande de démarrage `node server.js`. Ils donnent une URL publique du type
   `https://mon-serveur.onrender.com` — c'est cette URL à mettre dans le jeu.
2. **PC maison** : `node server.js` puis ouvre le port dans ta box (ou utilise
   un tunnel type Cloudflare Tunnel). Attention : un PC éteint = serveur coupé.

Le code PIN est stocké haché (SHA-256) : personne ne peut le lire, même pas le
serveur. La sauvegarde du joueur est envoyée telle quelle par le jeu.
