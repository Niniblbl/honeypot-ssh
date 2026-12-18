/*
 * honeypot.c : honeypot SSH à basse interaction.
 *
 * Le programme se fait passer pour un serveur OpenSSH : il réalise une vraie
 * négociation SSH (grâce à libssh), ce qui permet de récupérer les noms
 * d'utilisateur et mots de passe essayés par les robots. Toutes les tentatives
 * sont refusées : aucun shell n'est jamais ouvert, l'attaquant n'obtient rien.
 *
 * Architecture :
 *   processus principal ─ accepte les connexions
 *        └─ un processus fils par connexion (isolé : s'il plante, les autres continuent)
 *
 * Mesures de sécurité :
 *   - aucun accès au système n'est donné, quelle que soit la saisie ;
 *   - si lancé en root (pour écouter sur le port 22), le programme abandonne
 *     ses droits juste après avoir ouvert le port et les journaux ;
 *   - nombre de connexions simultanées, de tentatives et durée de session bornés ;
 *   - tout ce qui vient du client est nettoyé avant d'être journalisé.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <grp.h>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <libssh/callbacks.h>
#include <libssh/libssh.h>
#include <libssh/server.h>

#include "journal.h"

typedef struct {
    const char *adresse;
    const char *port;
    const char *cle_hote;
    const char *dossier_logs;
    const char *banniere;
    const char *utilisateur_systeme;
    int max_connexions;
    int max_tentatives;
    int delai_ms;
    int duree_max_s;
} config;

/* Comptes qui « existent » sur le faux serveur : pour eux, le journal écrit
 * "Failed password for root", pour les autres "Failed password for invalid user",
 * exactement comme le vrai sshd. */
static const char *COMPTES_FICTIFS[] = {"root", "ubuntu", "admin", "debian", "pi", NULL};

static volatile sig_atomic_t arret = 0;
static volatile sig_atomic_t fils_actifs = 0;

static void sur_arret(int sig) { (void)sig; arret = 1; }

static void sur_fils(int sig)
{
    (void)sig;
    int sauvegarde = errno;
    while (waitpid(-1, NULL, WNOHANG) > 0) fils_actifs--;
    errno = sauvegarde;
}

static int compte_existe(const char *utilisateur)
{
    for (int i = 0; COMPTES_FICTIFS[i]; i++)
        if (utilisateur && strcmp(utilisateur, COMPTES_FICTIFS[i]) == 0) return 1;
    return 0;
}

static void adresse_client(ssh_session s, char *ip, size_t taille, int *port)
{
    struct sockaddr_storage addr;
    socklen_t len = sizeof addr;
    snprintf(ip, taille, "?");
    *port = 0;
    if (getpeername(ssh_get_fd(s), (struct sockaddr *)&addr, &len) != 0) return;
    if (addr.ss_family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&addr;
        inet_ntop(AF_INET, &a->sin_addr, ip, taille);
        *port = ntohs(a->sin_port);
    } else if (addr.ss_family == AF_INET6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&addr;
        inet_ntop(AF_INET6, &a->sin6_addr, ip, taille);
        *port = ntohs(a->sin6_port);
    }
}

static double maintenant(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* État d'une connexion, partagé avec les fonctions de rappel de libssh */
typedef struct {
    const config *cfg;
    char ip[INET6_ADDRSTRLEN];
    int port;
    const char *client;
    int tentatives;
} etat_session;

/* Appelée par libssh à chaque mot de passe essayé */
static int sur_mot_de_passe(ssh_session s, const char *user, const char *pass, void *donnees)
{
    (void)s;
    etat_session *e = donnees;
    journal_tentative(e->ip, e->port, "password", user, pass, compte_existe(user), e->client);
    e->tentatives++;
    /* Petit délai, comme un vrai serveur : ralentit les robots (« tarpit ») */
    usleep((useconds_t)e->cfg->delai_ms * 1000);
    return SSH_AUTH_DENIED; /* refus systématique */
}

/* Appelée quand le client propose une clé publique */
static int sur_cle_publique(ssh_session s, const char *user, struct ssh_key_struct *cle,
                            char etat_signature, void *donnees)
{
    (void)s;
    (void)cle;
    etat_session *e = donnees;
    if (etat_signature == SSH_PUBLICKEY_STATE_NONE) /* simple proposition de clé */
        journal_tentative(e->ip, e->port, "publickey", user, NULL, compte_existe(user), e->client);
    return SSH_AUTH_DENIED;
}

/* Méthode "none" : le client demande quelles méthodes sont acceptées */
static int sur_aucune(ssh_session s, const char *user, void *donnees)
{
    (void)s;
    (void)user;
    (void)donnees;
    return SSH_AUTH_DENIED;
}

/* Gère une connexion, dans un processus fils. */
static void gerer_session(ssh_session s, const config *cfg)
{
    etat_session e = {.cfg = cfg};
    double debut = maintenant();

    alarm(cfg->duree_max_s); /* au-delà, le noyau termine le fils : pas de session éternelle */
    adresse_client(s, e.ip, sizeof e.ip, &e.port);

    struct ssh_server_callbacks_struct rappels = {
        .userdata = &e,
        .auth_password_function = sur_mot_de_passe,
        .auth_pubkey_function = sur_cle_publique,
        .auth_none_function = sur_aucune,
    };
    ssh_callbacks_init(&rappels);
    ssh_set_server_callbacks(s, &rappels);
    /* On n'annonce que le mot de passe, pour pousser les robots à en essayer */
    ssh_set_auth_methods(s, SSH_AUTH_METHOD_PASSWORD);

    if (ssh_handle_key_exchange(s) != SSH_OK) {
        /* Souvent un scanner qui lit juste la bannière puis raccroche */
        journal_connexion(e.ip, e.port, "(négociation SSH interrompue)");
        return;
    }
    e.client = ssh_get_clientbanner(s);
    journal_connexion(e.ip, e.port, e.client);

    ssh_event boucle = ssh_event_new();
    ssh_event_add_session(boucle, s);
    while (e.tentatives < cfg->max_tentatives && ssh_is_connected(s)) {
        if (ssh_event_dopoll(boucle, 1000) == SSH_ERROR) break; /* le client a raccroché */
    }
    ssh_event_remove_session(boucle, s);
    ssh_event_free(boucle);
    journal_deconnexion(e.ip, e.port, e.tentatives, maintenant() - debut);
}

/* Abandonne les droits root une fois le port et les journaux ouverts. */
static int abandonner_droits(const char *nom)
{
    if (geteuid() != 0) return 0;
    struct passwd *pw = getpwnam(nom);
    if (!pw) {
        fprintf(stderr, "Utilisateur système « %s » introuvable.\n", nom);
        return -1;
    }
    if (setgroups(0, NULL) != 0 || setgid(pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0) {
        perror("abandon des droits");
        return -1;
    }
    if (setuid(0) == 0) { /* vérification : on ne doit plus pouvoir redevenir root */
        fprintf(stderr, "Les droits root n'ont pas pu être abandonnés.\n");
        return -1;
    }
    fprintf(stderr, "Droits root abandonnés, le honeypot tourne en tant que « %s ».\n", nom);
    return 0;
}

static void aide(const char *prog)
{
    printf("Usage : %s [options]\n\n"
           "  -p PORT        port d'écoute (défaut 2222)\n"
           "  -a ADRESSE     adresse d'écoute (défaut 0.0.0.0)\n"
           "  -k FICHIER     clé d'hôte SSH (défaut keys/hostkey, créée par « make keys »)\n"
           "  -l DOSSIER     dossier des journaux (défaut logs)\n"
           "  -b TEXTE       version annoncée (défaut OpenSSH_8.9p1 Ubuntu-3ubuntu0.6)\n"
           "  -c N           connexions simultanées maximum (défaut 20)\n"
           "  -n N           tentatives par connexion avant de couper (défaut 6)\n"
           "  -d MS          délai après chaque tentative en millisecondes (défaut 500)\n"
           "  -t SECONDES    durée maximale d'une session (défaut 120)\n"
           "  -u UTILISATEUR utilisateur sous lequel tourner si lancé en root (défaut nobody)\n"
           "  -h             cette aide\n", prog);
}

int main(int argc, char **argv)
{
    config cfg = {"0.0.0.0", "2222", "keys/hostkey", "logs", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
                  "nobody", 20, 6, 500, 120};
    int opt;
    while ((opt = getopt(argc, argv, "p:a:k:l:b:c:n:d:t:u:h")) != -1) {
        switch (opt) {
        case 'p': cfg.port = optarg; break;
        case 'a': cfg.adresse = optarg; break;
        case 'k': cfg.cle_hote = optarg; break;
        case 'l': cfg.dossier_logs = optarg; break;
        case 'b': cfg.banniere = optarg; break;
        case 'c': cfg.max_connexions = atoi(optarg); break;
        case 'n': cfg.max_tentatives = atoi(optarg); break;
        case 'd': cfg.delai_ms = atoi(optarg); break;
        case 't': cfg.duree_max_s = atoi(optarg); break;
        case 'u': cfg.utilisateur_systeme = optarg; break;
        case 'h': aide(argv[0]); return 0;
        default: aide(argv[0]); return 2;
        }
    }
    if (cfg.max_connexions < 1 || cfg.max_tentatives < 1 || cfg.delai_ms < 0 || cfg.duree_max_s < 1) {
        fprintf(stderr, "Valeurs d'options invalides.\n");
        return 2;
    }

    char authlog[1024], json[1024];
    snprintf(authlog, sizeof authlog, "%s/auth.log", cfg.dossier_logs);
    snprintf(json, sizeof json, "%s/honeypot.json", cfg.dossier_logs);
    if (journal_open(authlog, json) != 0) return 1;

    ssh_init();
    ssh_bind bind = ssh_bind_new();
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDADDR, cfg.adresse);
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDPORT_STR, cfg.port);
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_HOSTKEY, cfg.cle_hote);
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BANNER, cfg.banniere);
    if (ssh_bind_listen(bind) < 0) {
        fprintf(stderr, "Impossible d'écouter sur %s:%s : %s\n", cfg.adresse, cfg.port, ssh_get_error(bind));
        fprintf(stderr, "La clé d'hôte existe-t-elle ? Lancer « make keys ».\n");
        return 1;
    }
    if (abandonner_droits(cfg.utilisateur_systeme) != 0) return 1;

    struct sigaction sa = {0};
    sa.sa_handler = sur_arret;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sa.sa_handler = sur_fils;
    sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    sigaction(SIGCHLD, &sa, NULL);

    printf("Honeypot SSH en écoute sur %s:%s (journaux dans %s/). Ctrl+C pour arrêter.\n",
           cfg.adresse, cfg.port, cfg.dossier_logs);
    fflush(stdout);

    while (!arret) {
        ssh_session session = ssh_new();
        if (!session) break;
        if (ssh_bind_accept(bind, session) != SSH_OK) {
            ssh_free(session);
            continue; /* interrompu par un signal (arrêt) ou client déjà parti */
        }
        if (fils_actifs >= cfg.max_connexions) {
            /* Trop de connexions : on coupe pour ne pas saturer la machine */
            ssh_disconnect(session);
            ssh_free(session);
            continue;
        }
        pid_t pid = fork();
        if (pid == 0) {
            signal(SIGCHLD, SIG_DFL);
            signal(SIGINT, SIG_DFL);
            signal(SIGTERM, SIG_DFL);
            ssh_bind_free(bind);
            gerer_session(session, &cfg);
            ssh_disconnect(session);
            ssh_free(session);
            journal_close();
            _exit(0);
        }
        if (pid > 0) fils_actifs++;
        else perror("fork");
        /* La session appartient désormais au fils : le parent libère sa copie */
        ssh_disconnect(session);
        ssh_free(session);
    }

    printf("\nArrêt du honeypot.\n");
    ssh_bind_free(bind);
    ssh_finalize();
    journal_close();
    return 0;
}
