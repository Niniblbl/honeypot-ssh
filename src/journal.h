/*
 * journal.h : écriture des événements du honeypot.
 *
 * Deux fichiers sont produits :
 *  - un journal au format auth.log (comme le vrai sshd), lisible par les outils
 *    habituels (grep, fail2ban, le Détecteur d'attaques…) ;
 *  - un journal JSON, une ligne par événement, avec tous les détails
 *    (dont le mot de passe essayé), facile à analyser ensuite.
 */
#ifndef JOURNAL_H
#define JOURNAL_H

#include <stddef.h>

/* Ouvre les deux fichiers en ajout. À faire avant de perdre les droits root. */
int journal_open(const char *authlog_path, const char *json_path);
void journal_close(void);

/* Événements */
void journal_connexion(const char *ip, int port, const char *client);
void journal_tentative(const char *ip, int port, const char *methode,
                       const char *utilisateur, const char *mot_de_passe,
                       int utilisateur_existe, const char *client);
void journal_deconnexion(const char *ip, int port, int tentatives, double duree);

/* Fonctions utilitaires exposées pour les tests */

/* Copie src dans dst en remplaçant tout caractère non imprimable par '?' et en
 * tronquant à max_len caractères. Empêche un attaquant d'injecter de fausses
 * lignes dans le journal avec un nom d'utilisateur contenant "\n". */
void nettoyer(char *dst, size_t taille_dst, const char *src, size_t max_len);

/* Échappe une chaîne pour l'insérer dans du JSON (guillemets, antislash,
 * caractères de contrôle). Renvoie 0, ou -1 si dst est trop petit. */
int echapper_json(char *dst, size_t taille_dst, const char *src);

#endif
