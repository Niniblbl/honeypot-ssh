/*
 * Tests unitaires du module journal : nettoyage et échappement des données
 * envoyées par les attaquants. Lancer avec : make test
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/journal.h"

static void test_nettoyer_bloque_injection(void)
{
    char out[64];
    /* Un attaquant essaie d'insérer une fausse ligne dans auth.log */
    nettoyer(out, sizeof out, "root\nDec 18 10:00:00 honeypot sshd[1]: Accepted password for root", 200);
    assert(strchr(out, '\n') == NULL);
    assert(strncmp(out, "root?Dec", 8) == 0);
}

static void test_nettoyer_tronque(void)
{
    char out[64];
    nettoyer(out, sizeof out, "aaaaaaaaaaaaaaaaaaaa", 5);
    assert(strcmp(out, "aaaaa") == 0);
    nettoyer(out, 4, "abcdef", 100); /* ne dépasse jamais la taille du tampon */
    assert(strcmp(out, "abc") == 0);
}

static void test_nettoyer_caracteres_non_ascii(void)
{
    char out[64];
    nettoyer(out, sizeof out, "r\x1b[31mt\xc3\xa9", 100);
    assert(strcmp(out, "r?[31mt??") == 0);
}

static void test_echapper_json(void)
{
    char out[128];
    assert(echapper_json(out, sizeof out, "mot \"de\" passe\\\n") == 0);
    assert(strcmp(out, "mot \\\"de\\\" passe\\\\\\n") == 0);
    assert(echapper_json(out, sizeof out, "\x01") == 0);
    assert(strcmp(out, "\\u0001") == 0);
}

static void test_echapper_json_tampon_trop_petit(void)
{
    char out[4];
    assert(echapper_json(out, sizeof out, "abcdef") == -1);
}

static void test_ecriture_fichiers(void)
{
    const char *a = "/tmp/test_hp_auth.log", *j = "/tmp/test_hp.json";
    remove(a);
    remove(j);
    assert(journal_open(a, j) == 0);
    journal_tentative("203.0.113.9", 40000, "password", "root", "123\"456", 1, "SSH-2.0-test");
    journal_tentative("203.0.113.9", 40000, "password", "oracle", "oracle", 0, "SSH-2.0-test");
    journal_close();

    char ligne[1024];
    FILE *f = fopen(a, "r");
    assert(fgets(ligne, sizeof ligne, f));
    assert(strstr(ligne, "Failed password for root from 203.0.113.9 port 40000 ssh2"));
    assert(fgets(ligne, sizeof ligne, f));
    assert(strstr(ligne, "Failed password for invalid user oracle from 203.0.113.9"));
    assert(!strstr(ligne, "oracle\"")); /* le mot de passe n'apparaît pas dans auth.log */
    fclose(f);

    f = fopen(j, "r");
    assert(fgets(ligne, sizeof ligne, f));
    assert(strstr(ligne, "\"mot_de_passe\":\"123\\\"456\""));
    fclose(f);
}

int main(void)
{
    test_nettoyer_bloque_injection();
    test_nettoyer_tronque();
    test_nettoyer_caracteres_non_ascii();
    test_echapper_json();
    test_echapper_json_tampon_trop_petit();
    test_ecriture_fichiers();
    printf("Tests unitaires : OK\n");
    return 0;
}
