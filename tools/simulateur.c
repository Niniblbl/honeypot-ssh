/*
 * simulateur.c : simule un robot qui attaque un serveur SSH par force brute.
 *
 * Sert uniquement à tester le honeypot en local : il essaie une liste de couples
 * utilisateur / mot de passe parmi les plus utilisés par les vrais robots.
 * À n'utiliser que contre ton propre honeypot.
 *
 *   ./simulateur -h 127.0.0.1 -p 2222 -n 30
 */
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libssh/libssh.h>

/* Couples typiques vus dans les journaux de honeypots publics */
static const char *IDENTIFIANTS[][2] = {
    {"root", "123456"},   {"root", "password"}, {"root", "root"},        {"admin", "admin"},
    {"root", "toor"},     {"ubuntu", "ubuntu"}, {"test", "test"},        {"user", "user"},
    {"oracle", "oracle"}, {"pi", "raspberry"},  {"postgres", "postgres"}, {"root", "12345678"},
    {"git", "git"},       {"guest", "guest"},   {"admin", "password"},   {"root", "admin123"},
    {"ftpuser", "ftpuser"}, {"deploy", "deploy"}, {"support", "support"}, {"root", "qwerty"},
};
#define NB_IDENTIFIANTS (int)(sizeof IDENTIFIANTS / sizeof IDENTIFIANTS[0])

int main(int argc, char **argv)
{
    const char *hote = "127.0.0.1";
    int port = 2222, total = NB_IDENTIFIANTS, par_connexion = 3, opt;
    while ((opt = getopt(argc, argv, "h:p:n:c:")) != -1) {
        switch (opt) {
        case 'h': hote = optarg; break;
        case 'p': port = atoi(optarg); break;
        case 'n': total = atoi(optarg); break;
        case 'c': par_connexion = atoi(optarg); break;
        default:
            fprintf(stderr, "Usage : %s [-h hôte] [-p port] [-n essais] [-c essais par connexion]\n", argv[0]);
            return 2;
        }
    }
    if (par_connexion < 1) par_connexion = 1;

    int essai = 0, reussites = 0;
    while (essai < total) {
        ssh_session s = ssh_new();
        int verbosite = SSH_LOG_NOLOG, non = 0;
        ssh_options_set(s, SSH_OPTIONS_HOST, hote);
        ssh_options_set(s, SSH_OPTIONS_PORT, &port);
        ssh_options_set(s, SSH_OPTIONS_LOG_VERBOSITY, &verbosite);
        ssh_options_set(s, SSH_OPTIONS_STRICTHOSTKEYCHECK, &non);
        ssh_options_set(s, SSH_OPTIONS_KNOWNHOSTS, "/dev/null");
        if (ssh_connect(s) != SSH_OK) {
            fprintf(stderr, "Connexion impossible à %s:%d : %s\n", hote, port, ssh_get_error(s));
            ssh_free(s);
            return 1;
        }
        /* Comme un robot : plusieurs essais par connexion, puis on se reconnecte */
        for (int i = 0; i < par_connexion && essai < total; i++, essai++) {
            const char *user = IDENTIFIANTS[essai % NB_IDENTIFIANTS][0];
            const char *pass = IDENTIFIANTS[essai % NB_IDENTIFIANTS][1];
            int r = ssh_userauth_password(s, user, pass);
            printf("[%2d] %-10s / %-12s -> %s\n", essai + 1, user, pass, r == SSH_AUTH_SUCCESS ? "ACCEPTÉ ?!" : "refusé");
            if (r == SSH_AUTH_SUCCESS) reussites++;
            if (r == SSH_AUTH_ERROR) break; /* le serveur a coupé */
        }
        ssh_disconnect(s);
        ssh_free(s);
    }
    printf("%d essais envoyés, %d acceptés (doit être 0 avec le honeypot).\n", essai, reussites);
    return reussites ? 1 : 0;
}
