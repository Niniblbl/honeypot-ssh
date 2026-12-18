# SSH Honeypot

![C](https://img.shields.io/badge/language-C11-blue) ![libssh](https://img.shields.io/badge/libssh-0.10%2B-informational) ![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)

*Version française : [README.fr.md](README.fr.md)*

A low-interaction SSH honeypot written in C. It poses as an OpenSSH server, completes a real SSH handshake, and records every username and password that automated bots try. Every login attempt is denied: no shell is ever opened, and attackers gain nothing.

Logs are written in the standard `auth.log` format, so they can be analysed directly by common tools and by my [Log Attack Detector](https://github.com/Niniblbl/Detecteur-d-attaques-dans-des-logs). A detailed JSON log captures everything else.

```
   bots on the Internet ──► SSH honeypot ──► auth.log ──► Log Attack Detector ──► alerts
                                  │
                                  └──────► honeypot.json ──► statistics (top passwords, IPs, tools)
```

## Motivation

The idea came from *Mr. Robot*. In season 1, Gideon Goddard, CEO of the security firm Allsafe, turns the compromised E Corp server (CS30) into a honeypot: a decoy that lets the hackers come back while every move they make is monitored. I wanted to understand how that really works, so I built my own. It is a trap that lets attackers come to me, so I can watch what they actually try.

## Features

- **Realistic SSH server** based on libssh: real key exchange and a configurable OpenSSH version banner.
- **Credential capture.** Usernames, passwords, public-key probes and the client software version (which often identifies the attack tool) are recorded.
- **Two log formats:**
  - `logs/auth.log`, identical to the real `sshd` format, including the `invalid user` distinction;
  - `logs/honeypot.json`, one JSON object per event (connection, attempt, disconnection).
- **Process isolation.** Each connection is handled in a separate child process, so a crash in one session cannot affect the others.
- **Tarpit.** A configurable delay after each attempt slows down brute-force bots.
- **Attack simulator** (`simulateur`) to test the honeypot locally, plus a statistics script.

## Security design

A honeypot is deliberately exposed to attackers, so its own code must be robust.

| Measure | Purpose |
|---|---|
| Authentication always fails; no channel or shell is ever opened | The attacker never gets access to the system |
| Root privileges dropped right after binding the port and opening the logs (`setuid`, verified) | Limits the impact of a vulnerability |
| Caps on concurrent connections, attempts per connection and session duration (`alarm`) | Resists resource exhaustion |
| Client-supplied strings sanitised before writing to `auth.log` | Prevents **log injection**: a username containing `\n` cannot forge fake log lines |
| JSON escaping and length limits on every field | The JSON log stays valid whatever the attacker sends |
| Each log line written with a single `write()` on an `O_APPEND` file | Lines from concurrent processes never interleave |
| Hardened build flags (`-fstack-protector-strong`, `_FORTIFY_SOURCE`, PIE, full RELRO) | Mitigates memory corruption bugs |
| Host key generated locally, never committed; logs excluded from Git | No secrets or personal data in the repository |

## Getting started

### Requirements

Linux (or WSL on Windows) with a C compiler and libssh:

```bash
sudo apt install build-essential libssh-dev openssh-client
```

### Build and test

```bash
git clone https://github.com/Niniblbl/honeypot-ssh.git
cd honeypot-ssh
make            # builds the honeypot and the simulator
make keys       # generates the SSH host key (once)
make test       # unit tests and end-to-end integration test
```

### Run locally

```bash
./honeypot -p 2222
```

From another terminal, attack it:

```bash
ssh -p 2222 root@localhost                 # manual attempt (any password is refused)
./simulateur -p 2222 -n 30                 # automated brute force, 30 attempts
./tools/stats.sh                           # summary: top IPs, usernames, passwords, clients
```

Then analyse the result with the Log Attack Detector:

```bash
python -m detecteur ../honeypot-ssh/logs/auth.log
```

### Sample output

`logs/auth.log`:
```
Dec 18 14:08:02 honeypot sshd[820]: Failed password for root from 127.0.0.1 port 42136 ssh2
Dec 18 14:08:02 honeypot sshd[822]: Failed password for invalid user oracle from 127.0.0.1 port 42154 ssh2
```

`logs/honeypot.json`:
```json
{"date":"2026-12-18T14:08:10+01:00","evenement":"connexion","ip":"127.0.0.1","port":55766,"client":"SSH-2.0-libssh_0.10.6"}
{"date":"2026-12-18T14:08:10+01:00","evenement":"tentative","ip":"127.0.0.1","port":55766,"methode":"password","utilisateur":"root","mot_de_passe":"123456","client":"SSH-2.0-libssh_0.10.6"}
{"date":"2026-12-18T14:08:10+01:00","evenement":"deconnexion","ip":"127.0.0.1","port":55766,"tentatives":3,"duree_s":1.6}
```

### Options

| Option | Description | Default |
|---|---|---|
| `-p PORT` | Listening port | `2222` |
| `-a ADDRESS` | Listening address | `0.0.0.0` |
| `-k FILE` | SSH host key | `keys/hostkey` |
| `-l DIR` | Log directory | `logs` |
| `-b TEXT` | Advertised server version | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` |
| `-c N` | Maximum concurrent connections | `20` |
| `-n N` | Attempts per connection before disconnecting | `6` |
| `-d MS` | Delay after each attempt (tarpit) | `500` |
| `-t SECONDS` | Maximum session duration | `120` |
| `-u USER` | Unprivileged user to switch to when started as root | `nobody` |

## Deployment on a server

To observe real attacks, the honeypot must be reachable from the Internet. A dedicated cloud VM is recommended. **Never deploy it on a corporate or home network.**

1. Move the real SSH server to another port (for example 2200) and make sure you can still log in on that port.
2. Run the honeypot in a locked-down container on port 22:
   ```bash
   docker build -t honeypot-ssh .
   docker run -d --name honeypot --restart unless-stopped \
     -p 22:2222 -v "$PWD/logs:/app/logs" --read-only --cap-drop ALL honeypot-ssh
   ```
   The container runs as an unprivileged user, with a read-only filesystem and no Linux capabilities.
3. Check `logs/` regularly. On a public IP address, the first attempts usually arrive within the hour.

## Project structure

```
src/honeypot.c       server: configuration, listening, one process per connection, libssh callbacks
src/journal.c/.h     auth.log and JSON logging, sanitisation and escaping
tools/simulateur.c   brute-force simulator for local testing (libssh client)
tools/stats.sh       statistics from the JSON log
tests/test_journal.c unit tests (log injection, JSON escaping, file output)
tests/integration.sh end-to-end test: honeypot + simulator + log checks
Dockerfile           hardened container for deployment
```

## Limitations and roadmap

- Low interaction only: the honeypot never offers a shell, so it does not capture what attackers do after logging in. Medium-interaction honeypots such as Cowrie emulate a fake shell for that purpose.
- Planned: a Telnet listener (heavily targeted by IoT botnets), GeoIP enrichment, and a daily report.

## Legal and ethical notes

Only deploy the honeypot on infrastructure you own or are authorised to use. The logs contain IP addresses, which are personal data under the GDPR: keep them private and delete them when they are no longer needed. The simulator must only be used against your own honeypot.

## Author

**Anita Pessel**, Computer Science & Networks engineering student at ISEN Brest
[Interactive résumé](https://niniblbl.github.io/interractive_cv/) · [GitHub](https://github.com/Niniblbl)
