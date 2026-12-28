# SpoolmanScale + Watchtower 3D

[Français](#français) | [English](#english)

## Français

Cette passerelle relie la balance [SpoolmanScale](https://github.com/Niko11111/SpoolmanScale)
à [Watchtower 3D](https://watchtower3d.com), le gestionnaire de fermes
d'impression (pas l'outil Docker du même nom).

```
Balance  --(API Spoolman)-->  passerelle  --(API publique)-->  Watchtower 3D
```

Le firmware de la balance n'est pas modifié : il suffit de la version
officielle **0.9.0 ou plus récente**, et les mises à jour officielles continuent
de fonctionner.

### Installation

1. Dans Watchtower : **My Account > API Keys**, créez une clé de portée
   **submit**. Le compte doit avoir le droit de modifier les filaments.
2. Sur une machine toujours allumée, avec Docker :

   ```bash
   cd watchtower3d-gateway
   cp .env.example .env      # puis remplissez les trois valeurs
   docker compose up -d --build
   docker compose logs       # doit afficher « Watchtower answers at ... »
   ```

3. Sur la page web de la balance, choisissez le serveur en ligne
   **Autre service** :
   - adresse : `http://IP-DE-LA-MACHINE:7913`
   - clé : la valeur de `GATEWAY_KEY`

   La balance prévient que la clé part sans HTTPS : c'est normal sur un réseau
   local. N'exposez pas le port 7913 sur Internet.

La balance affiche alors « Watchtower 3D ».

### Ce qui fonctionne

Reconnaître une bobine par son tag NFC, enregistrer le poids, la tare,
l'emplacement, la date de séchage et le prix, associer ou retirer un tag,
archiver, copier une bobine, en créer une depuis un tag Bambu Lab.

### Limites

- **Archiver** : l'API de Watchtower ne permet pas de changer le statut. Une
  bobine archivée sur la balance passe à 0 g dans Watchtower ; l'archivage
  lui-même n'est connu que de la passerelle.
- **Plusieurs tags** : Watchtower n'en garde qu'un par bobine. Les suivants,
  l'heure exacte de séchage et la dernière utilisation sont dans le volume
  `gateway-data` : sauvegardez-le.
- **Stock scellé** (une ligne pour plusieurs bobines) : pesée et tag sont
  refusés. Ouvrez d'abord une bobine dans Watchtower.
- **Créer depuis la base de filaments** et **vue AMS** : non disponibles.
- Les QR codes des étiquettes ouvrent Watchtower, pas la page de la bobine.

## English

This gateway connects the [SpoolmanScale](https://github.com/Niko11111/SpoolmanScale)
to [Watchtower 3D](https://watchtower3d.com), the print farm manager (not the
Docker tool of the same name). It serves the inventory API described in
[SpoolmanScale-Integration](https://github.com/Niko11111/SpoolmanScale-Integration)
and translates it to Watchtower's Public API v1 (1.6.0 or later, for the
chip UIDs printers report). The scale runs the official firmware, 0.9.0 or
later, unchanged.

1. In Watchtower, **My Account > API Keys**: create a key with the **submit**
   scope, owned by a user who may edit filament.
2. `cp .env.example .env`, fill in the three values, `docker compose up -d --build`.
3. On the scale's web page pick the online service **Other service**, address
   `http://MACHINE-IP:7913`, key: your `GATEWAY_KEY`. Keep port 7913 inside
   your network.

Limits: Watchtower's API cannot change a spool's status, so archiving sets
0 g there and the flag itself lives in the gateway. Watchtower holds one tag per
spool; further tags, the exact drying time and the last use live in the
`gateway-data` volume, so back it up. A sealed stock row (several spools) is
refused for weighing and tags. No filament database and no AMS view.

### Tests

```bash
python3 tests/test_gateway.py
python3 tests/fake_watchtower.py 8080      # a stand-in to try it without Watchtower
```

The stand-in follows Watchtower's published OpenAPI document. License: GPL-3.0,
as the rest of this repository.
