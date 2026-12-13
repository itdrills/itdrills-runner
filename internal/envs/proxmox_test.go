package envs

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testToken = "itdrills@pve!runner=0b1e5a8c-6f0e-4c1b-9d7e-2f3a4b5c6d7e"
	vmHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG0uRk3nX9Jp1z0a5bJ2kq7v6l8Q2m4yWcXnT1sY0eVd"
)

// fakePVE is just enough of the Proxmox API: resources, clone, config, resize, start/stop, delete,
// tasks (done at once) and the guest agent.
type fakePVE struct {
	mu      sync.Mutex
	vms     map[int]*resource
	conf    map[int]url.Values
	clone   map[int]url.Values
	calls   []string
	deleted []int
	auth    []string
	next    int
	fail    string // path fragment that answers 500
}

func newFakePVE() *fakePVE {
	return &fakePVE{
		next: 120,
		vms: map[int]*resource{
			9000: {VMID: 9000, Name: "ubuntu-2404-cloudinit", Node: "pve1", Pool: "itdrills", Template: 1},
			// Not ours: same prefix but no tag, tag but other pool, a family VM.
			101: {VMID: 101, Name: "itd-aaaaaa-netz", Node: "pve1", Pool: "itdrills", Status: "running"},
			102: {VMID: 102, Name: "itd-bbbbbb-netz", Node: "pve1", Pool: "home", Tags: Tag, Status: "running"},
			103: {VMID: 103, Name: "nas", Node: "pve1", Status: "running"},
		},
		conf:  map[int]url.Values{9000: {"scsi0": {"local-lvm:base-9000-disk-0,size=3584M"}}},
		clone: map[int]url.Values{},
	}
}

func (f *fakePVE) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = r.ParseForm()
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	f.calls = append(f.calls, r.Method+" "+path)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	reply := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }
	if f.fail != "" && strings.Contains(path, f.fail) {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": nil, "errors": map[string]string{"vmid": "kaputt"}})
		return
	}
	var id int
	var rest string
	if _, err := fmt.Sscanf(path, "/nodes/pve1/qemu/%d", &id); err == nil {
		rest = strings.TrimPrefix(path, fmt.Sprintf("/nodes/pve1/qemu/%d", id))
	}
	switch {
	case path == "/cluster/resources":
		var out []resource
		for _, vm := range f.vms {
			out = append(out, *vm)
		}
		reply(out)
	case path == "/cluster/nextid":
		reply(fmt.Sprint(f.next))
	case strings.HasPrefix(path, "/nodes/pve1/tasks/"):
		reply(map[string]string{"status": "stopped", "exitstatus": "OK"})
	case path == "/nodes/pve1/status":
		reply(map[string]any{"memory": map[string]any{"free": 6 << 30, "available": 12 << 30}})
	case rest == "/clone" && r.Method == http.MethodPost:
		n := f.next
		f.next++
		f.vms[n] = &resource{VMID: n, Name: r.PostForm.Get("name"), Node: "pve1", Pool: r.PostForm.Get("pool"), Status: "stopped"}
		f.conf[n] = url.Values{"scsi0": f.conf[id]["scsi0"]}
		f.clone[n] = r.PostForm
		reply("UPID:pve1:clone")
	case rest == "/config" && r.Method == http.MethodPut:
		for k, v := range r.PostForm {
			f.conf[id][k] = v
		}
		f.vms[id].Tags = r.PostForm.Get("tags")
		reply(nil)
	case rest == "/config":
		c := map[string]string{}
		for k := range f.conf[id] {
			c[k] = f.conf[id].Get(k)
		}
		reply(c)
	case rest == "/resize":
		f.conf[id]["resize"] = []string{r.PostForm.Get("disk") + "=" + r.PostForm.Get("size")}
		reply(nil)
	case rest == "/status/start":
		f.vms[id].Status = "running"
		reply("UPID:pve1:start")
	case rest == "/status/stop":
		f.vms[id].Status = "stopped"
		reply("UPID:pve1:stop")
	case rest == "" && r.Method == http.MethodDelete:
		f.deleted = append(f.deleted, id)
		delete(f.vms, id)
		reply("UPID:pve1:destroy")
	case rest == "/agent/network-get-interfaces":
		reply(map[string]any{"result": []map[string]any{
			{"name": "lo", "ip-addresses": []map[string]string{{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}}},
			{"name": "eth0", "ip-addresses": []map[string]string{
				{"ip-address": "fe80::1", "ip-address-type": "ipv6"}, {"ip-address": "10.77.0.23", "ip-address-type": "ipv4"}}},
		}})
	case rest == "/agent/file-read":
		switch r.Form.Get("file") {
		case "/etc/ssh/ssh_host_ed25519_key.pub":
			reply(map[string]any{"content": vmHostKey + " root@netz\n"})
		default:
			reply(map[string]any{"content": "{}"})
		}
	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

func pveFor(t *testing.T, f *fakePVE) *Proxmox {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	var fp []string
	for _, b := range sum {
		fp = append(fp, fmt.Sprintf("%02X", b))
	}
	tlsConf, err := pveTLS(strings.Join(fp, ":"), "")
	if err != nil {
		t.Fatal(err)
	}
	return &Proxmox{
		URL: srv.URL, Token: testToken, Node: "pve1", Pool: "itdrills", Storage: "local-lvm", Bridge: "vmbr1",
		Templates: map[string]string{"ubuntu-24.04": "ubuntu-2404-cloudinit"},
		Client:    &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConf}},
		Poll:      time.Millisecond, Wait: time.Second,
	}
}

type pveExec struct {
	mu    sync.Mutex
	calls []Target
	stdin []string
}

func (e *pveExec) Exec(_ context.Context, t Target, _ string, stdin string, _ io.Writer) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, t)
	e.stdin = append(e.stdin, stdin)
	return 0, nil
}

func TestProxmoxClonesIntoPoolWithTagAndBootstrapsWithPinnedKeys(t *testing.T) {
	f := newFakePVE()
	pve, ex := pveFor(t, f), &pveExec{}
	m := manager(t, pve, ex)
	m.Arch = "amd64"
	e, err := m.Up(context.Background(), verified(t))
	if err != nil {
		t.Fatal(err)
	}
	vm := f.vms[120]
	if vm == nil || vm.Name != e.MachineName("netz") || vm.Pool != "itdrills" || vm.Tags != Tag {
		t.Fatalf("clone not in pool with tag: %+v", vm)
	}
	conf := f.conf[120]
	for k, want := range map[string]string{"full": "1", "storage": "local-lvm", "pool": "itdrills"} {
		if got := f.clone[120].Get(k); got != want {
			t.Errorf("clone %s = %q, want %q", k, got, want)
		}
	}
	for k, want := range map[string]string{
		"net0": "virtio,bridge=vmbr1", "cores": "2", "memory": "4096", "ciuser": Admin, "agent": "1",
		"ciupgrade": "0", "ipconfig0": "ip=dhcp", "resize": "scsi0=20G",
	} {
		if conf.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, conf.Get(k), want)
		}
	}
	// sshkeys arrives URL-encoded once more (Proxmox quirk): spaces as %20, no '+'.
	if keys := conf.Get("sshkeys"); !strings.HasPrefix(keys, "ssh-ed25519%20AAAA") || strings.Contains(keys, "+") {
		t.Errorf("sshkeys encoding: %q", keys)
	}
	if vm.Status != "running" {
		t.Error("VM not started")
	}
	for _, a := range f.auth {
		if a != "PVEAPIToken="+testToken {
			t.Fatalf("authorization header %q", a)
		}
	}
	// First SSH: as admin, pinned to the key read over the API; afterwards the environment's own key.
	if len(ex.calls) < 3 || ex.calls[0].User != Admin || ex.calls[0].HostKey != vmHostKey {
		t.Fatalf("bootstrap not pinned to the VM's key: %+v", ex.calls[:1])
	}
	if !strings.Contains(ex.stdin[0], "useradd -m -s /bin/bash -G sudo learner") ||
		!strings.Contains(ex.stdin[0], "ITD_HOST_KEY") || !strings.Contains(ex.stdin[0], "hostnamectl set-hostname 'netz'") {
		t.Error("bootstrap script incomplete")
	}
	for _, c := range ex.calls[1:] {
		if c.HostKey != e.HostKey {
			t.Fatalf("after bootstrap the environment key must be pinned, got %q", c.HostKey)
		}
	}
	if e.Machines[0].Address != "10.77.0.23" {
		t.Errorf("address %q", e.Machines[0].Address)
	}

	if err := m.Delete(context.Background(), e.ID); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(f.deleted) != "[120]" {
		t.Fatalf("deleted %v, want only the new VM", f.deleted)
	}
}

func TestProxmoxNeverTouchesVMsOutsidePoolAndTag(t *testing.T) {
	f := newFakePVE()
	pve := pveFor(t, f)
	names, err := pve.List(context.Background())
	if err != nil || len(names) != 0 {
		t.Fatalf("List = %v, %v – only pool + tag count", names, err)
	}
	for _, name := range []string{"itd-aaaaaa-netz", "itd-bbbbbb-netz", "nas", "ubuntu-2404-cloudinit"} {
		if err := pve.Delete(context.Background(), name); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.deleted) != 0 {
		t.Fatalf("deleted %v", f.deleted)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "/status/stop") || strings.HasPrefix(c, "DELETE") {
			t.Fatalf("unexpected call %s", c)
		}
	}
}

func TestProxmoxPinsTheCertificate(t *testing.T) {
	pve := pveFor(t, newFakePVE())
	tlsConf, _ := pveTLS(strings.Repeat("AB:", 31)+"AB", "")
	pve.Client = &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConf}}
	_, err := pve.List(context.Background())
	if err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("want fingerprint error, got %v", err)
	}
}

func TestProxmoxErrorsKeepTheTokenOut(t *testing.T) {
	f := newFakePVE()
	f.fail = "/cluster/resources"
	pve := pveFor(t, f)
	_, err := pve.List(context.Background())
	if err == nil || !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), "kaputt") {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "0b1e5a8c") || strings.Contains(err.Error(), "runner=") {
		t.Fatal("token in error message")
	}
}

func TestProxmoxChecksTemplatesAndMemoryLocally(t *testing.T) {
	f := newFakePVE()
	pve := pveFor(t, f)
	pve.Templates = map[string]string{"ubuntu-22.04": "jammy"}
	m := manager(t, pve, &pveExec{})
	m.Arch = "amd64"
	if err := m.Check(verified(t)); err == nil || err.(*Refused).Reason != ReasonArch {
		t.Fatalf("missing template: %v", err)
	}
	if free, err := pve.FreeMemoryGB(); err != nil || free != 12 {
		t.Fatalf("free = %v, %v", free, err)
	}
}

func TestDiskSizeAndKeyEncoding(t *testing.T) {
	for entry, want := range map[string]float64{
		"local-lvm:vm-1-disk-0,size=3584M": 3.5, "local:9000/base.qcow2,size=20G": 20, "x,size=1T,ssd=1": 1024, "x": 0,
	} {
		if got := diskGB(entry); got != want {
			t.Errorf("diskGB(%q) = %v, want %v", entry, got, want)
		}
	}
	if got := sshKeysParam("ssh-ed25519 AAAA+b/c= itd-admin"); got != "ssh-ed25519%20AAAA%2Bb%2Fc%3D%20itd-admin" {
		t.Errorf("sshKeysParam = %q", got)
	}
}
