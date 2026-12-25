# Download and install ALA

All files are on the [release page](https://github.com/Ameya343/AI-Log-Analyzer/releases/latest). They are free and
need no account, no licence key and no Python.

| Your system | Take | Read |
|---|---|---|
| Windows 11 | `ALA-Setup-1.0.1.exe` | [Windows](#windows) |
| Ubuntu 22.04 or newer, Debian 12 or newer | `ala_1.0.1_amd64.deb` | [Ubuntu and Debian](#ubuntu-and-debian) |
| Red Hat Enterprise Linux, AlmaLinux, Rocky Linux or Oracle Linux 9 or newer | `ala-1.0.1-1.x86_64.rpm` | [Red Hat family](#red-hat-almalinux-rocky-and-oracle-linux) |
| Another Linux, or no administrator rights | `ala-1.0.1-linux-x86_64.tar.gz` | [Any Linux](#any-linux-without-administrator-rights) |
| Docker on Linux, Windows or Mac | the source; you build the image with one command | [Docker](#docker) |
| A company server | the `.deb` or `.rpm`, or Docker | [Company server](#company-server) |
| Kubernetes | the Helm chart in the source | [Kubernetes](#kubernetes) |

The Linux files need a 64-bit Intel or AMD processor and glibc 2.34 or newer (`ldd --version` shows it). For ARM
computers and Macs, use Docker or the [source](../README.md#run-from-the-source). Plan 2 GB of free memory and 1 GB of
disk space, plus room for your data.

## Windows

1. Download `ALA-Setup-1.0.1.exe` from the [release page](https://github.com/Ameya343/AI-Log-Analyzer/releases/latest)
   and open it. It needs no administrator rights.
2. The installer is not code-signed, so Windows may show "Windows protected your PC". Compare the file first if you
   like (see [Check a download](#check-a-download)), then choose **More info** and **Run anyway**.
3. Leave **Start ALA now** ticked. A window opens and shows a setup code.
4. Open http://127.0.0.1:8443, choose **First administrator**, and enter the code.

[packaging/README.md](../packaging/README.md#the-windows-installer) says where the program, the settings and the data are.

## Ubuntu and Debian

```bash
VERSION=1.0.1
FROM=https://github.com/Ameya343/AI-Log-Analyzer/releases/download/v$VERSION
curl -fLO "$FROM/ala_${VERSION}_amd64.deb"
curl -fLO "$FROM/SHA256SUMS-linux.txt"
sha256sum --check --ignore-missing SHA256SUMS-linux.txt &&
  sudo apt install "./ala_${VERSION}_amd64.deb"
```

It installs only if `sha256sum` answers `OK`. Then start ALA, now and at every boot, and ask for the setup code:

```bash
sudo systemctl enable --now ala
sudo ala user setup-code
```

Open http://127.0.0.1:8443 on the same computer, choose **First administrator**, and enter the code. To open the
console from other computers, set up HTTPS first: see [Company server](#company-server).

## Red Hat, AlmaLinux, Rocky and Oracle Linux

```bash
VERSION=1.0.1
FROM=https://github.com/Ameya343/AI-Log-Analyzer/releases/download/v$VERSION
curl -fLO "$FROM/ala-${VERSION}-1.x86_64.rpm"
curl -fLO "$FROM/SHA256SUMS-linux.txt"
sha256sum --check --ignore-missing SHA256SUMS-linux.txt &&
  sudo dnf install "./ala-${VERSION}-1.x86_64.rpm"
```

It installs only if `sha256sum` answers `OK`. Then:

```bash
sudo systemctl enable --now ala
sudo ala user setup-code
```

Open http://127.0.0.1:8443 on the same computer, choose **First administrator**, and enter the code.

## Any Linux, without administrator rights

```bash
VERSION=1.0.1
curl -fLO "https://github.com/Ameya343/AI-Log-Analyzer/releases/download/v$VERSION/ala-${VERSION}-linux-x86_64.tar.gz"
tar -xzf "ala-${VERSION}-linux-x86_64.tar.gz"
./ala/ala --dev --data-dir "$HOME/ala-data" serve
```

The terminal shows the setup code. Open http://127.0.0.1:8443 and enter it. Ctrl+C stops ALA, and the last command
starts it again with the same data. `--dev` is meant for trying ALA out: it keeps the master key next to the data. For
lasting use, take a package or Docker.

## Docker

You need Docker with the Compose plugin, and Git. There is no finished image to pull yet. Docker builds it from the
source on your computer, which takes a few minutes the first time and about 2 GB of disk space.

```bash
git clone --branch v1.0.1 https://github.com/Ameya343/AI-Log-Analyzer.git
cd AI-Log-Analyzer
docker build -t ala:1.0.1 .
mkdir -p deploy/secrets
docker run --rm ala:1.0.1 keygen > deploy/secrets/ala_master_key
chmod 700 deploy/secrets && chmod 644 deploy/secrets/ala_master_key
cp deploy/ala.small.yaml deploy/ala.yaml
docker compose -f deploy/docker-compose.yml up -d --wait
docker compose -f deploy/docker-compose.yml exec ala ala user setup-code
```

On Windows, run this in Git Bash. PowerShell 5 writes the key file in an encoding that ALA cannot read.

Open http://127.0.0.1:8443, choose **First administrator**, and enter the code. The container runs without root rights,
on a read-only file system, and is reachable from the same computer only.

| To | Run in the folder `AI-Log-Analyzer` |
|---|---|
| See what ALA says | `docker compose -f deploy/docker-compose.yml logs -f ala` |
| Change settings | edit `deploy/ala.yaml`, then `docker compose -f deploy/docker-compose.yml restart ala` |
| Stop, and keep the data | `docker compose -f deploy/docker-compose.yml down` |
| Start again | `docker compose -f deploy/docker-compose.yml up -d` |

Two files are yours alone and never belong in Git: `deploy/secrets/ala_master_key` and `deploy/ala.yaml`. The
`.gitignore` leaves both out.

## Company server

Install the `.deb` or `.rpm` as above. The package sets up a system service:

| What | Where |
|---|---|
| Program | `/opt/ala`, and the command `/usr/bin/ala` |
| Settings | `/etc/ala/ala.yaml`; [ala.example.yaml](../deploy/ala.example.yaml) explains every one |
| Master key and other secrets | `/etc/ala/ala.env`, readable by root only |
| Data | `/var/lib/ala`, readable by the service's own user `ala` only |
| Service | `ala.service`: runs as `ala`, without root rights, and can write to its data folder only |
| Messages | `journalctl -u ala` |

`sudo ala …` runs any [command](../README.md#command-line) with the server's settings and data, as the user `ala`.
After changing the settings, run `sudo systemctl restart ala`. If a setting is wrong, ALA stops with one line that
names it.

The server needs no internet connection: the rules and the ATT&CK data are in the package. Copy the package over, and
allow only the connections you set up yourself, such as to your SIEM or your clouds.

### HTTPS, so that others can open the console

ALA listens on `127.0.0.1` until you change that. Put a reverse proxy with your certificate in front. For nginx, save
this as `/etc/nginx/conf.d/ala.conf` and change the name and the two certificate files:

```nginx
server {
    listen 443 ssl;
    server_name ala.example.org;
    ssl_certificate     /etc/ssl/ala/fullchain.pem;
    ssl_certificate_key /etc/ssl/ala/key.pem;
    client_max_body_size 10m;

    location / {
        proxy_pass http://127.0.0.1:8443;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 1h;
    }
}
```

Tell ALA to believe the addresses that this proxy reports. Otherwise all visitors look like one in the audit log and in
the limits against password guessing. In `/etc/ala/ala.yaml`:

```yaml
api:
  host: 127.0.0.1
  port: 8443
  trusted_proxies: ["127.0.0.1/32"]
```

```bash
sudo nginx -t && sudo systemctl reload nginx
sudo systemctl restart ala
```

- On Red Hat systems, SELinux keeps nginx from connecting until you allow it:
  `sudo setsebool -P httpd_can_network_connect 1`.
- Open port 443 in the firewall, and leave 8443 closed.
- With Docker, the proxy's address is the one of the Docker network. Use `trusted_proxies: ["172.16.0.0/12"]` in
  `deploy/ala.yaml`.
- Without a proxy, ALA can use the certificate itself. Set `api.host: 0.0.0.0`, `api.tls_cert` and `api.tls_key`, and
  make both files readable for the group `ala`. The console is then at `https://<server>:8443`.

### PostgreSQL instead of SQLite

SQLite, the default, suits one server. Choose PostgreSQL before the first start if your team already runs and backs it
up, or if several servers will share the work. ALA does not move existing data from one to the other.

```bash
sudo -u postgres createuser --pwprompt ala
sudo -u postgres createdb --owner ala ala
```

Add the password to `/etc/ala/ala.env`, in single quotes: `ALA_DB_PASSWORD='…'`. In `/etc/ala/ala.yaml`:

```yaml
store:
  url: postgresql+psycopg://ala@localhost:5432/ala
  password: env:ALA_DB_PASSWORD
```

For a database on another server, encrypt the connection and check its certificate:
`postgresql+psycopg://ala@db.example.org:5432/ala?sslmode=verify-full&sslrootcert=/etc/ala/db-ca.pem`.

### Get logs in

Connect clouds, SIEMs and shippers in the console under **Integrations**. Syslog, files and Kafka are set in
`/etc/ala/ala.yaml` under `connectors`. See [operations.md](operations.md) for these, for sizing, and for several
servers with Kafka.

## Kubernetes

Build the image as under [Docker](#docker), push it to your own registry, and install the chart from the source:

```bash
helm install ala deploy/helm/ala --set image.repository=registry.example.org/ala -f my-values.yaml
```

[operations.md](operations.md#d-kubernetes-helm) lists the secret and the settings it needs. The chart passes
`helm lint`, but has not been tried on a real cluster.

## Back up

You need two things, and should keep them in different places: whoever has both can read everything, and without the
key nobody can.

1. **The master key.** Copy `/etc/ala/ala.env` (with Docker: `deploy/secrets/ala_master_key`) into your password safe,
   once.
2. **The data**, regularly:

```bash
sudo systemctl stop ala
sudo sh -c 'umask 077; tar -czf "ala-data-$(date +%F).tar.gz" -C / var/lib/ala etc/ala/ala.yaml'
sudo systemctl start ala
```

With Docker:

```bash
docker compose -f deploy/docker-compose.yml stop
docker compose -f deploy/docker-compose.yml cp ala:/var/lib/ala "../ala-data-$(date +%F)"
docker compose -f deploy/docker-compose.yml start
```

With PostgreSQL, back up the database with `pg_dump` as well.

To restore on a new server, install the package, put `ala.env` back, unpack the data and start:

```bash
sudo tar -xzf ala-data-*.tar.gz -C /
sudo chown -R ala:ala /var/lib/ala
sudo systemctl enable --now ala
```

## Update

Back up first. Then install the new version like the first time. Settings, key and data stay.

- **Windows, `.deb` and `.rpm`:** install the new file over the old version. On Linux, the service restarts by itself.
- **Docker:** `git fetch --tags`, `git checkout` the new version's tag, build the image under its new number, and run
  `docker compose -f deploy/docker-compose.yml up -d`.

Upgrade notes are in [operations.md](operations.md#5-upgrades).

## Uninstall

| System | Command | What stays |
|---|---|---|
| Windows | **Settings, Apps** | `%LOCALAPPDATA%\ALA` |
| Ubuntu, Debian | `sudo apt remove ala` | `/var/lib/ala` and `/etc/ala` |
| Red Hat family | `sudo dnf remove ala` | `/var/lib/ala` and `/etc/ala` |
| Docker | `docker compose -f deploy/docker-compose.yml down` | the volume `ala_ala-data` |

Delete what stays only when you are sure that nobody needs the data any more.

## Check a download

The release page shows a SHA-256 number for every file, and `SHA256SUMS-linux.txt` has those of the Linux files. Yours
must be the same:

| System | Command |
|---|---|
| Linux | `sha256sum ala_1.0.1_amd64.deb` |
| Windows (PowerShell) | `Get-FileHash ALA-Setup-1.0.1.exe` |

This shows that the file arrived complete. No file is signed yet, so the numbers are only as trustworthy as the GitHub
page they are on.
