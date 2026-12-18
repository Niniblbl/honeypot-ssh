# Honeypot SSH

![C](https://img.shields.io/badge/langage-C11-blue) ![libssh](https://img.shields.io/badge/libssh-0.10%2B-informational) ![Plateforme](https://img.shields.io/badge/plateforme-Linux-lightgrey)

*English version: [README.md](README.md)*

Honeypot SSH à basse interaction écrit en C. Il se fait passer pour un serveur OpenSSH, réalise une vraie négociation SSH et enregistre chaque nom d'utilisateur et mot de passe essayés par les robots. Toutes les tentatives de connexion sont refusées : aucun shell n'est jamais ouvert, l'attaquant n'obtient rien.

Les journaux sont écrits au format standard `auth.log` : ils s'analysent directement avec les outils habituels et avec mon [Détecteur d'attaques dans des logs](https://github.com/Niniblbl/Detecteur-d-attaques-dans-des-logs). Un journal JSON détaillé enregistre tout le reste.

```
   robots sur Internet ──► honeypot SSH ──► auth.log ──► Détecteur d'attaques ──► alertes
                                │
                                └──────► honeypot.json ──► statistiques (mots de passe, IP, outils)
```

## Pourquoi ce projet

L'idée vient de *Mr. Robot*. Dans la saison 1, Gideon Goddard, le patron de la société de sécurité Allsafe, transforme le serveur d'E Corp piraté (CS30) en honeypot : un leurre qui laisse les hackers revenir pendant que chacun de leurs gestes est surveillé, pour piéger fsociety. J'ai voulu comprendre comment ça fonctionne vraiment, alors j'ai construit le mien. C'est un piège qui laisse les attaquants venir à moi, pour observer ce qu'ils essaient réellement.

## Fonctionnalités

- **Serveur SSH réaliste**, basé sur libssh : vraie négociation de clés et bannière de version OpenSSH configurable.
- **Capture des identifiants.** Noms d'utilisateur, mots de passe, propositions de clés publiques et version du logiciel client, qui permet souvent d'identifier l'outil d'attaque.
- **Deux formats de journal :**
  - `logs/auth.log`, identique au format du vrai `sshd`, y compris la distinction `invalid user` ;
  - `logs/honeypot.json`, un objet JSON par événement (connexion, tentative, déconnexion).
- **Isolation par processus.** Chaque connexion est traitée dans un processus fils séparé : un plantage dans une session n'affecte pas les autres.
- **Tarpit.** Un délai configurable après chaque tentative ralentit les robots de force brute.
- **Simulateur d'attaque** (`simulateur`) pour tester le honeypot en local, et un script de statistiques.

## Sécurité

Un honeypot est volontairement exposé aux attaquants : son propre code doit donc être robuste.

| Mesure | Objectif |
|---|---|
| Authentification toujours refusée, aucun canal ni shell n'est ouvert | L'attaquant n'accède jamais au système |
| Abandon des droits root juste après l'ouverture du port et des journaux (`setuid`, vérifié) | Limiter l'impact d'une éventuelle faille |
| Limites sur les connexions simultanées, les tentatives par connexion et la durée de session (`alarm`) | Résister à l'épuisement des ressources |
| Nettoyage des chaînes envoyées par le client avant l'écriture dans `auth.log` | Empêcher l'**injection de logs** : un nom d'utilisateur contenant `\n` ne peut pas créer de fausses lignes |
| Échappement JSON et longueur bornée pour chaque champ | Le journal JSON reste valide quoi que l'attaquant envoie |
| Chaque ligne écrite en un seul `write()` sur un fichier ouvert en `O_APPEND` | Les lignes de processus concurrents ne se mélangent jamais |
| Options de compilation durcies (`-fstack-protector-strong`, `_FORTIFY_SOURCE`, PIE, RELRO complet) | Atténuer les erreurs de corruption mémoire |
| Clé d'hôte générée localement et jamais versionnée, journaux exclus de Git | Aucun secret ni donnée personnelle dans le dépôt |

## Démarrage

### Prérequis

Linux (ou WSL sous Windows) avec un compilateur C et libssh :

```bash
sudo apt install build-essential libssh-dev openssh-client
```

### Compilation et tests

```bash
git clone https://github.com/Niniblbl/honeypot-ssh.git
cd honeypot-ssh
make            # compile le honeypot et le simulateur
make keys       # génère la clé d'hôte SSH (une seule fois)
make test       # tests unitaires et test d'intégration de bout en bout
```

### Lancement en local

```bash
./honeypot -p 2222
```

Depuis un autre terminal, attaquez-le :

```bash
ssh -p 2222 root@localhost                 # tentative manuelle (tout mot de passe est refusé)
./simulateur -p 2222 -n 30                 # force brute automatisée, 30 tentatives
./tools/stats.sh                           # résumé : IP, utilisateurs, mots de passe, clients
```

Puis analysez le résultat avec le Détecteur d'attaques :

```bash
python -m detecteur ../honeypot-ssh/logs/auth.log
```

### Exemple de journaux

`logs/auth.log` :
```
Dec 18 14:08:02 honeypot sshd[820]: Failed password for root from 127.0.0.1 port 42136 ssh2
Dec 18 14:08:02 honeypot sshd[822]: Failed password for invalid user oracle from 127.0.0.1 port 42154 ssh2
```

`logs/honeypot.json` :
```json
{"date":"2026-12-18T14:08:10+01:00","evenement":"connexion","ip":"127.0.0.1","port":55766,"client":"SSH-2.0-libssh_0.10.6"}
{"date":"2026-12-18T14:08:10+01:00","evenement":"tentative","ip":"127.0.0.1","port":55766,"methode":"password","utilisateur":"root","mot_de_passe":"123456","client":"SSH-2.0-libssh_0.10.6"}
{"date":"2026-12-18T14:08:10+01:00","evenement":"deconnexion","ip":"127.0.0.1","port":55766,"tentatives":3,"duree_s":1.6}
```

### Options

| Option | Description | Défaut |
|---|---|---|
| `-p PORT` | Port d'écoute | `2222` |
| `-a ADRESSE` | Adresse d'écoute | `0.0.0.0` |
| `-k FICHIER` | Clé d'hôte SSH | `keys/hostkey` |
| `-l DOSSIER` | Dossier des journaux | `logs` |
| `-b TEXTE` | Version de serveur annoncée | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` |
| `-c N` | Connexions simultanées maximum | `20` |
| `-n N` | Tentatives par connexion avant déconnexion | `6` |
| `-d MS` | Délai après chaque tentative (tarpit) | `500` |
| `-t SECONDES` | Durée maximale d'une session | `120` |
| `-u UTILISATEUR` | Utilisateur sans privilèges adopté si lancé en root | `nobody` |

## Déploiement sur un serveur

Pour observer de vraies attaques, le honeypot doit être joignable depuis Internet. Une machine virtuelle dédiée dans le cloud est recommandée. **Ne jamais le déployer sur un réseau d'entreprise ou domestique.**

1. Déplacez le vrai serveur SSH sur un autre port (par exemple 2200) et vérifiez que vous pouvez toujours vous y connecter.
2. Lancez le honeypot dans un conteneur verrouillé, sur le port 22 :
   ```bash
   docker build -t honeypot-ssh .
   docker run -d --name honeypot --restart unless-stopped \
     -p 22:2222 -v "$PWD/logs:/app/logs" --read-only --cap-drop ALL honeypot-ssh
   ```
   Le conteneur tourne avec un utilisateur sans privilèges, un système de fichiers en lecture seule et aucune capacité Linux.
3. Consultez `logs/` régulièrement. Sur une adresse IP publique, les premières tentatives arrivent généralement dans l'heure.

## Structure du projet

```
src/honeypot.c       serveur : configuration, écoute, un processus par connexion, rappels libssh
src/journal.c/.h     journalisation auth.log et JSON, nettoyage et échappement
tools/simulateur.c   simulateur de force brute pour les tests en local (client libssh)
tools/stats.sh       statistiques à partir du journal JSON
tests/test_journal.c tests unitaires (injection de logs, échappement JSON, écriture des fichiers)
tests/integration.sh test de bout en bout : honeypot + simulateur + vérification des journaux
Dockerfile           conteneur durci pour le déploiement
```

## Limites et évolutions prévues

- Basse interaction uniquement : le honeypot n'offre jamais de shell, il ne capture donc pas ce que font les attaquants une fois connectés. Les honeypots à moyenne interaction comme Cowrie émulent un faux shell dans ce but.
- Prévu : un service Telnet (très ciblé par les botnets IoT), la géolocalisation des IP et un rapport quotidien.

## Aspects légaux et éthiques

Ne déployez le honeypot que sur une infrastructure qui vous appartient ou que vous êtes autorisé·e à utiliser. Les journaux contiennent des adresses IP, qui sont des données personnelles au sens du RGPD : gardez-les confidentiels et supprimez-les lorsqu'ils ne sont plus utiles. Le simulateur ne doit être utilisé que contre votre propre honeypot.

## Auteure

**Anita Pessel**, étudiante ingénieure en informatique et réseaux à l'ISEN Brest
[CV interactif](https://niniblbl.github.io/interractive_cv/) · [GitHub](https://github.com/Niniblbl)
