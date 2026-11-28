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
| Serrure (`lock`) | présente, **ouverture désactivée pour l'instant** (voir Limites) |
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
     "sec_key": "<secKey Tuya, 16 caractères>"
   }
   ```
3. *Paramètres → Appareils et services → Ajouter une intégration → Tuya BLE Lock*, puis saisir
   l'e-mail, le mot de passe, l'indicatif pays (ex. `33`) et la région (`eu`) du compte Tuya.
   Le coffre est ensuite détecté automatiquement via Bluetooth (adaptateur local ou proxy ESPHome).

## Limites actuelles

- **Ouverture / fermeture non activée pour le Nedis** : la charge utile de déverrouillage propre à
  cet appareil n'est pas encore validée ; `lock.unlock` renvoie volontairement une erreur.
  Seule l'écriture du volume (DP 31) est autorisée afin de préserver l'appairage existant.
- L'état verrouillé/déverrouillé du Nedis est affiché comme « inconnu » (polarité moteur non validée).
- La détection du Nedis repose sur une adresse BLE codée en dur (`E2:8E:3A:54:D4:26`) et sur une
  correspondance MAC/UUID cloud codée en dur dans `tuya_cloud.py` : un autre coffre Nedis
  nécessite d'adapter ces valeurs.
- Le premier appairage BLE d'un coffre non lié au cloud n'est pas supporté.

## Services

Voir `custom_components/tuya_ble_lock/services.yaml` (gestion des codes, empreintes, badges,
mots de passe temporaires) – non pris en charge par le coffre Nedis.

## Prérequis

- Home Assistant 2024.6 ou plus récent, avec Bluetooth (adaptateur local ou proxy ESPHome).

## Licence

MIT – voir [LICENSE](LICENSE).
