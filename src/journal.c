/*
 * journal.c : écriture des journaux (format auth.log et JSON).
 *
 * Plusieurs processus fils écrivent dans les mêmes fichiers. Chaque ligne est
 * donc construite entièrement en mémoire puis envoyée en un seul write() sur un
 * fichier ouvert en O_APPEND : le noyau garantit que deux lignes ne se mélangent
 * pas.
 */
#define _GNU_SOURCE
#include "journal.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define LIGNE_MAX 4096
#define CHAMP_MAX 128 /* longueur maximale gardée pour un champ envoyé par le client */

static int fd_authlog = -1;
static int fd_json = -1;

int journal_open(const char *authlog_path, const char *json_path)
{
    fd_authlog = open(authlog_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    fd_json = open(json_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    if (fd_authlog < 0 || fd_json < 0) {
        perror("ouverture des journaux");
        return -1;
    }
    return 0;
}

void journal_close(void)
{
    if (fd_authlog >= 0) close(fd_authlog);
    if (fd_json >= 0) close(fd_json);
    fd_authlog = fd_json = -1;
}

void nettoyer(char *dst, size_t taille_dst, const char *src, size_t max_len)
{
    size_t i = 0;
    if (taille_dst == 0) return;
    for (; src && src[i] && i < max_len && i + 1 < taille_dst; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
    }
    dst[i] = '\0';
}

int echapper_json(char *dst, size_t taille_dst, const char *src)
{
    size_t j = 0;
    for (size_t i = 0; src && src[i]; i++) {
        unsigned char c = (unsigned char)src[i];
        char tmp[8];
        const char *ajout = tmp;
        if (c == '"') ajout = "\\\"";
        else if (c == '\\') ajout = "\\\\";
        else if (c == '\n') ajout = "\\n";
        else if (c == '\r') ajout = "\\r";
        else if (c == '\t') ajout = "\\t";
        else if (c < 0x20 || c == 0x7f) snprintf(tmp, sizeof tmp, "\\u%04x", c);
        else { tmp[0] = (char)c; tmp[1] = '\0'; }
        size_t n = strlen(ajout);
        if (j + n + 1 > taille_dst) return -1;
        memcpy(dst + j, ajout, n);
        j += n;
    }
    if (j + 1 > taille_dst) return -1;
    dst[j] = '\0';
    return 0;
}

static void ecrire(int fd, const char *ligne)
{
    if (fd < 0) return;
    size_t n = strlen(ligne);
    if (write(fd, ligne, n) != (ssize_t)n) {
        /* Journal plein ou supprimé : on ne fait pas planter le honeypot pour autant. */
    }
}

/* Date au format syslog classique : "Dec 18 10:15:32" */
static void date_syslog(char *buf, size_t taille)
{
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, taille, "%b %e %H:%M:%S", &tm);
}

/* Date ISO 8601 avec fuseau : "2026-12-18T10:15:32+01:00" */
static void date_iso(char *buf, size_t taille)
{
    time_t t = time(NULL);
    struct tm tm;
    char fuseau[8];
    localtime_r(&t, &tm);
    strftime(buf, taille, "%Y-%m-%dT%H:%M:%S", &tm);
    strftime(fuseau, sizeof fuseau, "%z", &tm); /* +0100 -> +01:00 */
    size_t n = strlen(buf);
    snprintf(buf + n, taille - n, "%.3s:%.2s", fuseau, fuseau + 3);
}

/* Champ JSON texte, nettoyé (longueur bornée) puis échappé */
static void champ_json(char *dst, size_t taille, const char *valeur)
{
    char court[CHAMP_MAX * 6 + 1];
    size_t i = 0;
    /* On borne la longueur sans retirer les caractères spéciaux : ils sont échappés,
     * et c'est justement intéressant de voir ce que les robots envoient. */
    for (; valeur && valeur[i] && i < CHAMP_MAX; i++) court[i] = valeur[i];
    court[i] = '\0';
    if (echapper_json(dst, taille, court) != 0) snprintf(dst, taille, "(trop long)");
}

void journal_connexion(const char *ip, int port, const char *client)
{
    char date[40], cli[CHAMP_MAX * 6 + 1], ligne[LIGNE_MAX];
    date_iso(date, sizeof date);
    champ_json(cli, sizeof cli, client ? client : "");
    snprintf(ligne, sizeof ligne,
             "{\"date\":\"%s\",\"evenement\":\"connexion\",\"ip\":\"%s\",\"port\":%d,\"client\":\"%s\"}\n",
             date, ip, port, cli);
    ecrire(fd_json, ligne);
}

void journal_tentative(const char *ip, int port, const char *methode,
                       const char *utilisateur, const char *mot_de_passe,
                       int utilisateur_existe, const char *client)
{
    char date[40], ligne[LIGNE_MAX];

    /* 1) auth.log : même format que le vrai sshd, sans le mot de passe */
    char user_propre[CHAMP_MAX + 1];
    nettoyer(user_propre, sizeof user_propre, utilisateur, CHAMP_MAX);
    date_syslog(date, sizeof date);
    if (strcmp(methode, "password") == 0) {
        snprintf(ligne, sizeof ligne, "%s honeypot sshd[%d]: Failed password for %s%s from %s port %d ssh2\n",
                 date, (int)getpid(), utilisateur_existe ? "" : "invalid user ", user_propre, ip, port);
    } else {
        snprintf(ligne, sizeof ligne, "%s honeypot sshd[%d]: Failed %s for %s%s from %s port %d ssh2\n",
                 date, (int)getpid(), methode, utilisateur_existe ? "" : "invalid user ", user_propre, ip, port);
    }
    ecrire(fd_authlog, ligne);

    /* 2) JSON : tous les détails */
    char u[CHAMP_MAX * 6 + 1], p[CHAMP_MAX * 6 + 1], cli[CHAMP_MAX * 6 + 1];
    date_iso(date, sizeof date);
    champ_json(u, sizeof u, utilisateur);
    champ_json(p, sizeof p, mot_de_passe ? mot_de_passe : "");
    champ_json(cli, sizeof cli, client ? client : "");
    snprintf(ligne, sizeof ligne,
             "{\"date\":\"%s\",\"evenement\":\"tentative\",\"ip\":\"%s\",\"port\":%d,\"methode\":\"%s\","
             "\"utilisateur\":\"%s\",\"mot_de_passe\":\"%s\",\"client\":\"%s\"}\n",
             date, ip, port, methode, u, p, cli);
    ecrire(fd_json, ligne);
}

void journal_deconnexion(const char *ip, int port, int tentatives, double duree)
{
    char date[40], ligne[LIGNE_MAX];
    date_iso(date, sizeof date);
    snprintf(ligne, sizeof ligne,
             "{\"date\":\"%s\",\"evenement\":\"deconnexion\",\"ip\":\"%s\",\"port\":%d,"
             "\"tentatives\":%d,\"duree_s\":%.1f}\n",
             date, ip, port, tentatives, duree);
    ecrire(fd_json, ligne);
}
