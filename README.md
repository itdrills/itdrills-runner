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
- **Terminals survive a reload.** If tmux is installed on a host, every terminal runs in its own
  tmux session on a separate tmux server (`tmux -L itdrills`), so page changes and reloads keep
  the shell, its output and running programs. `persistent_shell: false` on a host turns this off.
- **Results are practice, not proof.** Checks on your own infrastructure count as exercise only.

## Set up without editing YAML

`itdrills-runner configure` asks for everything – like `aws configure` – and writes `config.yaml` for you:

```bash
itdrills-runner configure        # laptop: ~/.config/itdrills-runner/config.yaml
```

- **Fresh VMs with Multipass?** Detects Multipass and free disk space, asks for the limits per environment.
- **Machines you already have** (Proxmox VMs, LXC containers, your own servers): name from the course, address,
  user, key. The runner fetches the host key itself and shows its fingerprint – compare it on the machine with
  `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` before you confirm. It then tests the login and `sudo -n`.
- **Registration code** from the page "Register runner" at the end (or later with `register`).

Running it again extends the configuration: current values are the defaults, machines can be added or removed,
the previous file is kept as `config.yaml.bak`. Nothing is written if a step fails or you abort.
One runner serves Multipass and existing machines together – you need a second runner only on another computer.

The same without questions, for scripts and Ansible:

```bash
itdrills-runner config multipass -cpus 4 -memory 8 -disk 60
itdrills-runner config add-host k0s-ctrl learner@192.168.10.31 -identity ~/.ssh/itdrills_runner -fingerprint SHA256:…
itdrills-runner config remove-host k0s-ctrl
itdrills-runner config show      # never prints key contents
itdrills-runner config path
```

Without `-config`, every command uses `$ITDRILLS_RUNNER_CONFIG`, else `/etc/itdrills-runner/config.yaml` if it
exists, else `~/.config/itdrills-runner/config.yaml`. For the system service below, run it as the service user:
`sudo -u itdrills-runner itdrills-runner configure -config /etc/itdrills-runner/config.yaml`.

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

## Throw-away environments on Proxmox

**Status: built and tested against a fake Proxmox API; not yet run on a real Proxmox VE.** It needs
Proxmox VE 8.1 or newer (privileges below are the names of Proxmox VE 9; on 8.x use `VM.Monitor` instead
of the two `VM.GuestAgent.*`).

How it works:

1. The runner clones your cloud-init template into **one pool**, tags the VM `itdrills`, sets CPU, memory,
   disk, `net0` on **your bridge** and the built-in cloud-init fields (`ciuser itd-admin`, an SSH key
   created for this environment, DHCP), then starts it.
2. Custom cloud-init user data would need a snippet file on the Proxmox host, which an API token cannot
   upload. So the runner reads the VM's SSH host key **through the Proxmox API** (QEMU guest agent,
   pinned TLS) – never "trust on first use" – and creates the user `learner` and its own pinned host key
   over that SSH connection.
3. Setup and readiness then run exactly as with Multipass.

The runner only touches VMs that are in its pool **and** carry the tag **and** are in its local record
**and** carry the name prefix `itd-<id>-`. Templates and every other VM are never stopped or deleted.

### Prepare Proxmox (as root on the Proxmox host)

A template with the QEMU guest agent (the Ubuntu cloud image does not include it):

```bash
apt install libguestfs-tools
wget https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img
virt-customize -a noble-server-cloudimg-amd64.img --install qemu-guest-agent
pveum pool add itdrills --comment "ITDrills runner: throw-away VMs"
qm create 9000 --name ubuntu-2404-cloudinit --pool itdrills --memory 2048 --cores 2 \
  --net0 virtio,bridge=vmbr1 --scsihw virtio-scsi-pci --agent 1 --serial0 socket --vga serial0
qm set 9000 --scsi0 local-lvm:0,import-from=/root/noble-server-cloudimg-amd64.img
qm set 9000 --ide2 local-lvm:cloudinit --boot order=scsi0
qm template 9000
```

A user that may only work in the pool, and its token:

```bash
pveum role add ITDrillsRunner --privs "VM.Allocate,VM.Audit,VM.Clone,VM.Config.CPU,VM.Config.Memory,VM.Config.Disk,VM.Config.Network,VM.Config.Cloudinit,VM.Config.Options,VM.PowerMgmt,VM.GuestAgent.Audit,VM.GuestAgent.FileRead"
pveum role add ITDrillsRunnerStorage --privs "Datastore.AllocateSpace,Datastore.Audit"
pveum role add ITDrillsRunnerNet --privs "SDN.Use"
pveum user add itdrills@pve --comment "ITDrills runner"
pveum acl modify /pool/itdrills --users itdrills@pve --roles ITDrillsRunner
pveum acl modify /storage/local-lvm --users itdrills@pve --roles ITDrillsRunnerStorage
pveum acl modify /sdn/zones/localnetwork/vmbr1 --users itdrills@pve --roles ITDrillsRunnerNet
pveum user token add itdrills@pve runner --privsep 0
```

Put `itdrills@pve!runner=<secret>` into the `token_file` on the runner machine with `chmod 600`. The
certificate fingerprint for `fingerprint:` is shown by `pvenode cert info`. Optional: `Sys.Audit` on
`/nodes/<node>` lets the runner check free memory before it creates anything.

The bridge (`vmbr1` above) should be a network of its own with DHCP and internet access for `apt`, and the
runner must be able to reach it over SSH – never put lab VMs on the family's home network.

Terminal bytes travel through the ITDrills gateway over TLS. They are not end-to-end encrypted, and they are not
stored or logged – neither by ITDrills nor by the runner.

## Verify a release

Releases contain static binaries for Linux and macOS (amd64, arm64), `SHA256SUMS` and an SPDX SBOM. They are
built reproducibly by GitHub Actions; `scripts/release-build.sh` rebuilds them bit for bit.

```bash
sha256sum -c SHA256SUMS --ignore-missing          # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify itdrills-runner_linux_amd64 --repo itdrills/itdrills-runner
itdrills-runner version                           # shows how many ITDrills signing keys are compiled in
```

How releases are made: [RELEASING.md](RELEASING.md).

## Roadmap

- [x] Protocol v1 design and runner MVP: registration, signed authentication, PTY over SSH for mapped hosts,
      heartbeat, revocation, local emergency stop
- [ ] Server side in ITDrills: registration page, runner status, provider `runner`
- [x] Reproducible releases with signed provenance and SBOM (draft until a maintainer publishes)
- [ ] Key rotation command, ssh-agent support
- [x] Opt-in check commands (readiness): signed bundles, per-host opt-in, exit codes only
      (ITDrills signing key 1 compiled in since 2026-12-14)
- [x] Throw-away environments with Multipass: signed bundles, local limits, own machines only
- [x] Start environments from the chapter in ITDrills (button)
- [x] Proxmox backend (isolated pool, templates, clones) – tested against a fake API so far

## License

[Apache License 2.0](LICENSE)
