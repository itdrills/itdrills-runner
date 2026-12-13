# ITDrills Runner

> **Status: early development – not usable yet.** The runner side of protocol v1 is implemented
> ([PROTOCOL.md](PROTOCOL.md)); the ITDrills server side is being built.

The ITDrills Runner connects **your own lab infrastructure** – a homelab Kubernetes cluster, an
OpenBao instance, Proxmox VMs – to the browser terminal on [itdrills.com](https://itdrills.com),
so you can work through a course chapter on machines you already run.

## How it is meant to work

1. You install the runner on one machine in your network.
2. It opens an **outbound-only** connection to ITDrills (HTTPS, port 443). No inbound ports,
   no VPN, no port forwarding.
3. You register it once with a single-use token and map course roles to your machines
   (for example `cp1` → `k8s-master.lab`).
4. When you start a chapter with your own infrastructure, the terminal in the browser opens a
   shell on the mapped machine through the runner.

## Principles

- **Your credentials stay with you.** Kubeconfigs, tokens and keys never leave your network.
- **Nothing is changed automatically.** The runner never runs setup scripts on your machines;
  ITDrills only checks whether the expected starting state is there and tells you what is missing.
- **Least privilege.** The runner only provides terminal sessions on the machines you mapped,
  for the duration of a session, and can be revoked at any time.
- **Checks only if you allow them, and only signed ones.** With `checks: true` on a host, the
  runner may run the chapter's read-only check commands there – but only commands from a bundle
  signed offline by ITDrills (the keys are compiled into the runner). A compromised ITDrills
  server cannot make your runner run its own commands. Only exit codes are reported.
- **Results are practice, not proof.** Checks on your own infrastructure count as exercise only.

## Try it (once the server side is live)

```bash
go build -o itdrills-runner ./cmd/itdrills-runner
sudo install -m 755 itdrills-runner /usr/local/bin/
sudo useradd --system --home /var/lib/itdrills-runner --shell /usr/sbin/nologin itdrills-runner
sudo install -d -m 700 -o itdrills-runner /etc/itdrills-runner /var/lib/itdrills-runner
sudo cp examples/config.yaml /etc/itdrills-runner/config.yaml      # then edit it
sudo chown itdrills-runner /etc/itdrills-runner/config.yaml && sudo chmod 600 /etc/itdrills-runner/config.yaml
sudo -u itdrills-runner itdrills-runner check -config /etc/itdrills-runner/config.yaml
sudo -u itdrills-runner itdrills-runner register -config /etc/itdrills-runner/config.yaml -name homelab <TOKEN>
sudo cp packaging/itdrills-runner.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now itdrills-runner
```

Emergency stop: `sudo -u itdrills-runner itdrills-runner stop -config …` closes every terminal within seconds
and disconnects the runner; the service keeps running. `itdrills-runner start` reconnects it.

Registering again (for example after you revoked the runner in ITDrills) needs only a new token:
`register` always creates a fresh key, and keeps the old one if the new registration fails.
Then restart the service: `sudo systemctl restart itdrills-runner`.

## Throw-away environments (Multipass)

Instead of mapping machines you already have, the runner can create fresh ones for a chapter with
[Multipass](https://canonical.com/multipass) on your laptop and delete them afterwards:

```bash
itdrills-runner env up     -config config.yaml -bundle tag01.env.json   # create, set up, check
itdrills-runner env list   -config config.yaml
itdrills-runner env delete -config config.yaml <ID>
```

- Off until you add `environments.multipass` with limits to `config.yaml` (see `examples/config.yaml`).
- Run the runner as **your own user** (Multipass only accepts users in the group owning its socket),
  for example with `state_dir: ~/.local/state/itdrills-runner` – a leading `~/` is expanded.
- With a runner connected, the ITDrills chapter offers **New environment** and shows each step.
- What is created comes from an **environment bundle signed offline by ITDrills**: machine sizes,
  Ubuntu image and the chapter's setup scripts (shown in plain text in the bundle). The setup runs
  as root **only inside the new machines**; the runner checks the chapter's readiness afterwards.
- Free memory is checked locally; ITDrills only ever learns "fits" or a reason, never numbers.
- The runner deletes only machines it created (local record **and** the name prefix `itd-<id>-`).
- Setup output stays on your machine (`<state_dir>/envs/<id>/logs/`).
- The roles of a ready environment (for example `netz`) become terminal aliases automatically.



Terminal bytes travel through the ITDrills gateway over TLS. They are not end-to-end encrypted, and they are not
stored or logged – neither by ITDrills nor by the runner.

## Roadmap

- [x] Protocol v1 design and runner MVP: registration, signed authentication, PTY over SSH for mapped hosts,
      heartbeat, revocation, local emergency stop
- [ ] Server side in ITDrills: registration page, runner status, provider `runner`
- [ ] Signed releases (goreleaser, cosign, SBOM)
- [ ] Key rotation command, ssh-agent support
- [x] Opt-in check commands (readiness): signed bundles, per-host opt-in, exit codes only
      (active once the first ITDrills key is compiled in)
- [x] Throw-away environments with Multipass: signed bundles, local limits, own machines only
- [x] Start environments from the chapter in ITDrills (button)
- [ ] Proxmox backend (isolated pool, templates, clones)

## License

[Apache License 2.0](LICENSE)
