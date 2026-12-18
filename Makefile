# Honeypot SSH : compilation
#   make            compile le honeypot et le simulateur
#   make keys       génère la clé d'hôte SSH (une seule fois)
#   make test       tests unitaires + test d'intégration
#   make run        lance le honeypot sur le port 2222

CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Wformat=2 -Wshadow -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
LDFLAGS ?= -pie -Wl,-z,relro,-z,now
LDLIBS   = -lssh

all: honeypot simulateur

honeypot: src/honeypot.c src/journal.c src/journal.h
	$(CC) $(CFLAGS) -o $@ src/honeypot.c src/journal.c $(LDFLAGS) $(LDLIBS)

simulateur: tools/simulateur.c
	$(CC) $(CFLAGS) -o $@ tools/simulateur.c $(LDFLAGS) $(LDLIBS)

keys: keys/hostkey

keys/hostkey:
	mkdir -p keys
	ssh-keygen -t ed25519 -f keys/hostkey -N "" -q -C honeypot
	@echo "Clé d'hôte créée dans keys/hostkey"

tests/test_journal: tests/test_journal.c src/journal.c src/journal.h
	$(CC) $(CFLAGS) -o $@ tests/test_journal.c src/journal.c $(LDFLAGS)

test: all keys tests/test_journal
	./tests/test_journal
	./tests/integration.sh

run: honeypot keys
	mkdir -p logs
	./honeypot -p 2222

clean:
	rm -f honeypot simulateur tests/test_journal

.PHONY: all keys test run clean
