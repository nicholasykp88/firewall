# firewall

nftables host firewall for CentOS / Rocky / Alma / RHEL 9+ and Ubuntu 22.04+ / Debian. Each server decides
its own ports in `firewall.yaml`; the CDN address lists in `lists/` come from this repository and are
renewed at every release.

## Install (as root)

```
curl -fsSL https://raw.githubusercontent.com/nicholasykp88/firewall/main/install.sh | bash
```

What it does:

1. installs git, nftables and PyYAML (`dnf` or `apt-get`); stops if Python is older than 3.9
   (CentOS 7, Ubuntu 20.04);
2. clones this repository to `/scripts/firewall` (or updates it);
3. lists the other firewalls it found — firewalld, ufw, iptables / netfilter-persistent, csf / lfd,
   fail2ban, shorewall, other nft tables (Docker / Podman / libvirt tables are kept);
4. first time only: writes `firewall.yaml` with this server's SSH port and asks for your trusted IPs
   (office, VPN — they reach every port and are never banned);
5. `configure`: asks about every port that is open on this server;
6. `apply`: loads the rules and waits 60 s for you to type `yes` — without it the old rules come back
   and nothing else happens;
7. after `yes`: removes the other firewalls and turns on `firewall.service` (at boot),
   `firewall-sshban.timer` (SSH ban, every minute) and `firewall-update.timer` (lists, daily 04:00).

Running it again is safe: it keeps the server's `firewall.yaml`.

## Updates

- **CDN lists:** automatic. Daily at 04:00 `firewall.py update` takes `lists/` from this repository when
  it has a newer commit and loads it into the running firewall; rules and code are not touched.
- **New firewall version:** run the install line again, or `cd /scripts/firewall && git pull --ff-only &&
  python3 firewall.py apply`.

## Not in this repository

Each server's `firewall.yaml` (its ports and trusted IPs), API keys, and the script that generates `lists/`.
