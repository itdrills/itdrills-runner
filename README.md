# ITDrills Runner

> **Status: early development – not usable yet.** The protocol is being designed (see below).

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
- **Results are practice, not proof.** Checks on your own infrastructure count as exercise only.

## Roadmap

- Protocol design (tunnel, mutual TLS, token rotation, revocation, heartbeat)
- MVP: SSH executor for mapped hosts
- Registration and status in the ITDrills web app
- Proxmox executor (isolated pool, templates, clones)

## License

[Apache License 2.0](LICENSE)
