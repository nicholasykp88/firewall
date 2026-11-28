# firewall

nftables host firewall. Each server decides its own ports in `firewall.yaml`; the CDN address lists in
`lists/` come from this repository and are renewed at every release.

Needs: root, Python 3.11 with PyYAML, nftables. The systemd units expect the clone at `/scripts/firewall`.

## Install on a server

1. Give the server read-only access to this private repository (once per server):

   ```
   ssh-keygen -t ed25519 -N "" -f /root/.ssh/firewall_deploy
   cat /root/.ssh/firewall_deploy.pub
   ```

   Add that key on GitHub: nicholasykp88/firewall → Settings → Deploy keys → Add, **read-only**. Then
   add to `/root/.ssh/config`:

   ```
   Host github-firewall
     HostName github.com
     User git
     IdentityFile /root/.ssh/firewall_deploy
   ```

2. Clone: `git clone github-firewall:nicholasykp88/firewall.git /scripts/firewall && cd /scripts/firewall`
3. `firewall.yaml`: copy one from a server that already runs it (`scp <server>:/scripts/firewall/firewall.yaml .`),
   then `python3 firewall.py configure` — it goes through every port on **this** server and writes the file.
4. `python3 firewall.py apply`, then type `yes` within 60 s (no `yes` = the old rules come back).
5. Start at boot, SSH ban every minute, lists every day:

   ```
   cp systemd/*.service systemd/*.timer /etc/systemd/system/ && systemctl daemon-reload
   systemctl enable firewall.service
   systemctl enable --now firewall-sshban.timer firewall-update.timer
   ```

## Updates

- **CDN lists:** `firewall-update.timer` runs `python3 firewall.py update` daily at 04:00: when this
  repository has a newer commit, it takes `lists/` only and loads it into the running firewall. The
  rules and the code are not touched.
- **New firewall version:** `git pull --ff-only && python3 firewall.py apply`, then `yes`.

## Not in this repository

`firewall.yaml` (each server's own), API keys, and the script that generates `lists/` — they stay on the
release server.
