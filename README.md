# Tuya BLE Lock – coffre à clés Nedis

[![Validate](https://github.com/TheFab21/tuya_ble_lock/actions/workflows/validate.yml/badge.svg)](https://github.com/TheFab21/tuya_ble_lock/actions/workflows/validate.yml)
[![HACS Custom](https://img.shields.io/badge/HACS-Custom-41BDF5.svg)](https://hacs.xyz/docs/faq/custom_repositories)

Intégration personnalisée Home Assistant pour piloter en Bluetooth (BLE, en local) les serrures
Tuya, adaptée au **coffre à clés Nedis BTHKB11BK** (product id Tuya `7cj3lrfp`).

Elle est dérivée de l'intégration [`tuya_ble_lock`](https://github.com/tkhadimullin/tuya_ble_lock) de tkhadimullin (licence MIT), avec une prise en charge
spécifique du protocole de session Nedis (sécurité 14/15).

## Fonctionnalités

| Entité | Nedis BTHKB11BK |
|---|---|
| Serrure (`lock`) | ✅ ouverture via DP71 `ble_unlock_check` (**expérimental, à valider sur l'appareil**) ; état d'après le DP47 (moteur) |
| Batterie | ✅ (DP 8) |
| Volume du clavier (`select`) | ✅ mute / low / normal / high (DP 31) |
| État porte, moteur, RTC, dernière alarme, derniers événements (code, BLE, distant) | ✅ capteurs |
| Connexion persistante (`switch`), rafraîchir l'état (`button`) | ✅ |

Les autres serrures Tuya BLE (profils `qqmu5mit`, `wwbdbt3h`, profil par défaut) restent supportées.

## Installation

### Via HACS (dépôt personnalisé)
1. HACS → menu ⋮ → *Dépôts personnalisés* → ajouter `https://github.com/TheFab21/tuya_ble_lock`, catégorie **Intégration**.
2. Installer **Tuya BLE Lock (Nedis keybox)** puis redémarrer Home Assistant.

### Manuelle
Copier `custom_components/tuya_ble_lock` dans le dossier `config/custom_components/` de Home Assistant, puis redémarrer.

## Configuration

1. Le coffre doit déjà être appairé dans l'application Tuya / Smart Life / Nedis SmartLife.
2. Créer le fichier `config/nedis_keys.json` (il n'est **jamais** versionné) :
   ```json
   {
     "local_key": "<localKey Tuya, 16 caractères>",
     "sec_key": "<secKey Tuya, 16 caractères>",
     "ble_unlock_check": "<facultatif : statut cloud du DP71, en base64>"
   }
   ```
3. *Paramètres → Appareils et services → Ajouter une intégration → Tuya BLE Lock*, puis saisir
   l'e-mail, le mot de passe, l'indicatif pays (ex. `33`) et la région (`eu`) du compte Tuya.
   Le coffre est ensuite détecté automatiquement via Bluetooth (adaptateur local ou proxy ESPHome).

## Ouverture (DP71 `ble_unlock_check`)

L'ouverture suit le format Tuya « Unlock and lock » (DP71, 19 octets) :
`id central | id périphérique | nombre aléatoire (8) | action | horodatage | méthode | info`.
Le nombre aléatoire est propre à chaque coffre (fixé lors de l'appairage avec l'application) ;
le code générique `12345678` ne fonctionne pas. Il est repris de la dernière valeur DP71
rapportée par le coffre, dans cet ordre :

1. la valeur mémorisée par l'intégration (mise à jour à chaque rapport DP71 du coffre) ;
2. `ble_unlock_check` dans `nedis_keys.json` ;
3. le statut `dps["71"]` du coffre dans le cloud Tuya (lu avec le compte configuré).

Si le cloud n'a aucune valeur DP71, ouvrez le coffre une fois depuis l'application Tuya.
La réponse du coffre est vérifiée (identifiants inversés, même nombre aléatoire, code retour 0) ;
en cas de refus, l'erreur indique la raison (`random number error`, `parameter error`…).

`lock.lock` ne fait rien sur le Nedis : le coffre se reverrouille seul quelques secondes après l'ouverture.

## Limites actuelles

- **Ouverture pas encore testée sur un vrai coffre** : à valider (activer les logs `debug` de
  `custom_components.tuya_ble_lock` pour le premier essai).
- Interprétation du DP47 supposée : `01` = pêne libéré (≈ 4 s), `00` = verrouillé.
- La détection du Nedis repose sur une adresse BLE codée en dur (`E2:8E:3A:54:D4:26`) et sur une
  correspondance MAC/UUID cloud codée en dur dans `tuya_cloud.py` : un autre coffre Nedis
  nécessite d'adapter ces valeurs.
- Le premier appairage BLE d'un coffre non lié au cloud n'est pas supporté.
- Gestion des codes : formats Tuya standard, **pas encore testés sur le coffre** ; le décodage de la liste lue sur le coffre (DP54) est à confirmer.

## Événements du coffre (journal)

Le coffre envoie chaque ouverture avec son heure réelle (trames `0x8003`) : code (DP13),
Bluetooth (DP19), code temporaire (DP55)… quand Home Assistant y est connecté
(« Persistent connection » activé).

- Capteur **Last unlock** : méthode et code utilisés (nom si le code a été créé depuis
  Home Assistant, sinon `#<hw_id>`), avec l'heure en attribut `time`.
- Capteur **Last opened** : heure de la dernière ouverture.
- Événement Home Assistant **`tuya_ble_lock_event`** pour les automatisations :

```yaml
trigger:
  - trigger: event
    event_type: tuya_ble_lock_event
    event_data:
      method: code
action:
  - action: notify.mobile_app_telephone
    data:
      message: "Coffre ouvert avec {{ trigger.event.data.name or ('code #' ~ trigger.event.data.value) }} à {{ trigger.event.data.time }}"
```

### Journal des ouvertures

- Entité **Lock activity** (type événement) : chaque ouverture ou alarme y est enregistrée
  (type `code`, `bluetooth`, `temporary_code`…, avec le code et l'heure) et apparaît dans
  l'historique et le journal de bord de Home Assistant.
- Capteur **Lock log** : les 50 derniers événements (plus récent en premier) dans l'attribut
  `events`, conservés après redémarrage.

Carte Markdown pour le tableau de bord (adapter le nom de l'entité) :

```yaml
type: markdown
title: Journal du coffre
content: >
  {% for e in state_attr('sensor.bluetooth_keybox_bthkb11bk_lock_log', 'events') or [] %}
  - **{{ as_timestamp(e.time) | timestamp_custom('%d/%m %H:%M') }}** — {{ e.label }}
  {% else %}
  Aucun événement
  {% endfor %}
```

### Historique du coffre (option « Read lock history »)

Comme le firmware de référence des serrures Tuya (`tuya_ble_lock_sdk`), le coffre **garde chaque
événement en mémoire jusqu'à ce qu'on en accuse réception**, puis l'efface et envoie le suivant.
La lecture de l'historique se demande en écrivant le DP69.

| Interrupteur « Read lock history » | Home Assistant voit | Journal de l'application Tuya |
|---|---|---|
| **Off** (par défaut) | les ouvertures faites pendant qu'il est connecté | complet |
| **On** | tout l'historique, y compris pendant les déconnexions, avec l'heure réelle (DP69 + accusés de réception à chaque connexion) | perd les événements lus par Home Assistant |

Chaque événement récupéré déclenche un `tuya_ble_lock_event`.

## Codes du clavier (Nedis)

Services (Outils de développement → Actions) :

| Service | Rôle | DP Tuya |
|---|---|---|
| `tuya_ble_lock.add_pin` | Ajouter un code permanent (6 à 10 chiffres) pour une personne — ✅ validé sur BTHKB11BK | DP1 |
| `tuya_ble_lock.delete_credential` | Supprimer un code (par personne, `credential_id`, ou `hw_id` pour un code créé dans l'app Tuya) | DP2 |
| `tuya_ble_lock.create_temp_password` | Code temporaire : début/fin, nombre d'utilisations (0 = illimité, 1 = usage unique), jours et plage horaire facultatifs | DP51 |
| `tuya_ble_lock.delete_temp_password` | Supprimer un code temporaire (`password_id` ou `hw_id`) | DP52 |
| `tuya_ble_lock.list_codes` | Lister les codes et codes temporaires (avec réponse) ; `probe: true` teste plusieurs formats de lecture sur le coffre (diagnostic) | DP54 |

Exemple de code temporaire valable en semaine de 8 h à 18 h :

```yaml
action: tuya_ble_lock.create_temp_password
data:
  device_id: <id de l'appareil>
  name: Femme de ménage
  pin_code: "482913"
  effective_time: "2026-12-01 00:00:00"
  expiry_time: "2026-12-31 23:59:00"
  weekdays: [mon, tue, wed, thu, fri]
  daily_start: "08:00"
  daily_end: "18:00"
```

`list_codes` renvoie les codes créés depuis Home Assistant (nom, personne, `hw_id`, période)
et, avec `read_lock: true`, la liste lue sur le coffre (`lock_codes`) : type, emplacement
(`hw_id`) et membre de chaque code, y compris ceux créés dans l'application Tuya ou au clavier
(`created_in: tuya_app_or_keypad`). Le coffre ne renvoie pas les codes temporaires : seuls ceux
créés depuis Home Assistant sont listés.

## Autres services

Voir `custom_components/tuya_ble_lock/services.yaml` (empreintes et badges pour les autres serrures).

## Prérequis

- Home Assistant 2024.6 ou plus récent, avec Bluetooth (adaptateur local ou proxy ESPHome).

## Publier une version

Augmenter `version` dans `custom_components/tuya_ble_lock/manifest.json` et fusionner dans `main` :
le workflow **Release** publie automatiquement la release `vX.Y.Z` avec `tuya_ble_lock.zip`
(rien n'est fait si cette release existe déjà). Il peut aussi être lancé à la main
(Actions → Release → Run workflow) ou par le push d'un tag `vX.Y.Z`.

## Licence

MIT – voir [LICENSE](LICENSE).
