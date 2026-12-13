package envs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/itdrills/itdrills-runner/internal/config"
)

// Tag marks every VM the runner creates on Proxmox. Delete needs the tag, the pool and the local record.
const Tag = "itdrills"

// Bootstrapper is a backend that cannot pass our cloud-init user data. Proxmox only offers its
// built-in cloud-init fields over the API (custom user data needs a snippet file on the host), so
// the VM starts with the admin key only; the runner reads the VM's host key over the hypervisor API
// – pinned TLS, never trust on first use – and finishes users and host key over SSH.
type Bootstrapper interface {
	LaunchWithKey(ctx context.Context, name string, n Node, adminPublicKey string) error
	HostKey(ctx context.Context, name string) (string, error)
}

// ImageChecker reports whether the backend can create a machine from image (Proxmox: a template).
type ImageChecker interface {
	HasImage(image string) bool
}

// Proxmox creates VMs by cloning a cloud-init template into one pool, with the tag itdrills.
type Proxmox struct {
	URL       string // https://pve.lab:8006
	Token     string // user@realm!tokenid=secret – never logged, never in errors
	Node      string
	Pool      string
	Storage   string
	Bridge    string
	Templates map[string]string
	Client    *http.Client
	Poll      time.Duration // task and agent polling, default 2s
	Wait      time.Duration // how long to wait for the guest agent, default 5m
}

// NewProxmox builds the backend from config.yaml with a pinned TLS connection.
func NewProxmox(p config.Proxmox) (*Proxmox, error) {
	token, err := p.Token()
	if err != nil {
		return nil, err
	}
	tlsConf, err := pveTLS(p.Fingerprint, p.CAFile)
	if err != nil {
		return nil, err
	}
	return &Proxmox{
		URL: strings.TrimSuffix(p.URL, "/"), Token: token, Node: p.Node, Pool: p.Pool, Storage: p.Storage,
		Bridge: p.Bridge, Templates: p.Templates,
		Client: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConf}},
	}, nil
}

// pveTLS pins the certificate by its SHA-256 fingerprint, or trusts only the given CA file, or the
// system roots. Proxmox ships a self-signed certificate; the fingerprint is on its web UI.
func pveTLS(fingerprint, caFile string) (*tls.Config, error) {
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("environments.proxmox.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("environments.proxmox.ca_file: no certificate found")
		}
		conf.RootCAs = pool
	}
	if fingerprint != "" {
		want, err := hex.DecodeString(strings.ReplaceAll(fingerprint, ":", ""))
		if err != nil || len(want) != sha256.Size {
			return nil, errors.New("environments.proxmox.fingerprint: invalid")
		}
		// The chain is not checked against roots; instead the leaf must be exactly this certificate.
		conf.InsecureSkipVerify = true
		conf.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("proxmox: no certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if !bytes.Equal(got[:], want) {
				return errors.New("proxmox: certificate fingerprint does not match environments.proxmox.fingerprint")
			}
			return nil
		}
	}
	return conf, nil
}

func (p *Proxmox) Name() string { return "proxmox" }

func (p *Proxmox) HasImage(image string) bool { return p.Templates[image] != "" }

func (p *Proxmox) poll() time.Duration {
	if p.Poll > 0 {
		return p.Poll
	}
	return 2 * time.Second
}

// apiError keeps the status and Proxmox's message, never the request headers.
type apiError struct {
	Method, Path, Status, Detail string
}

func (e *apiError) Error() string {
	msg := fmt.Sprintf("proxmox %s %s: %s", e.Method, e.Path, e.Status)
	if e.Detail != "" {
		msg += " (" + e.Detail + ")"
	}
	return msg
}

// call sends one API request; form values go in the body (POST, PUT) or the query (GET, DELETE).
func (p *Proxmox) call(ctx context.Context, method, path string, form url.Values, out any) error {
	u := p.URL + "/api2/json" + path
	var body io.Reader
	if method == http.MethodPost || method == http.MethodPut {
		body = strings.NewReader(form.Encode())
	} else if len(form) > 0 {
		u += "?" + form.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+p.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := p.Client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err // drop the URL: it carries no secret, but keep messages short
		}
		return fmt.Errorf("proxmox %s %s: %w", method, path, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return err
	}
	var env struct {
		Data   json.RawMessage   `json:"data"`
		Errors map[string]string `json:"errors"`
	}
	_ = json.Unmarshal(raw, &env)
	if res.StatusCode/100 != 2 {
		var details []string
		for k, v := range env.Errors {
			details = append(details, k+": "+strings.TrimSpace(v))
		}
		return &apiError{Method: method, Path: path, Status: res.Status, Detail: strings.Join(details, "; ")}
	}
	if out != nil {
		return json.Unmarshal(env.Data, out)
	}
	return nil
}

// resource is one VM from /cluster/resources.
type resource struct {
	VMID     int    `json:"vmid"`
	Name     string `json:"name"`
	Node     string `json:"node"`
	Pool     string `json:"pool"`
	Tags     string `json:"tags"`
	Template int    `json:"template"`
	Status   string `json:"status"`
}

func (r resource) tagged() bool {
	for _, t := range strings.FieldsFunc(r.Tags, func(c rune) bool { return c == ';' || c == ',' || c == ' ' }) {
		if t == Tag {
			return true
		}
	}
	return false
}

// owned is the only test for touching a VM: our node, our pool, our tag, not a template.
func (p *Proxmox) owned(r resource) bool {
	return r.Node == p.Node && r.Pool == p.Pool && r.tagged() && r.Template == 0
}

func (p *Proxmox) resources(ctx context.Context) ([]resource, error) {
	var out []resource
	err := p.call(ctx, http.MethodGet, "/cluster/resources", url.Values{"type": {"vm"}}, &out)
	return out, err
}

// find returns our VM with this name, or nil.
func (p *Proxmox) find(ctx context.Context, name string) (*resource, error) {
	all, err := p.resources(ctx)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Name == name && p.owned(all[i]) {
			return &all[i], nil
		}
	}
	return nil, nil
}

func (p *Proxmox) vmPath(id int, rest string) string {
	return fmt.Sprintf("/nodes/%s/qemu/%d%s", url.PathEscape(p.Node), id, rest)
}

// task waits for a Proxmox task (UPID) to finish successfully.
func (p *Proxmox) task(ctx context.Context, upid string) error {
	path := fmt.Sprintf("/nodes/%s/tasks/%s/status", url.PathEscape(p.Node), url.PathEscape(upid))
	for {
		var st struct {
			Status     string `json:"status"`
			ExitStatus string `json:"exitstatus"`
		}
		if err := p.call(ctx, http.MethodGet, path, nil, &st); err != nil {
			return err
		}
		if st.Status == "stopped" {
			if st.ExitStatus != "OK" {
				return fmt.Errorf("proxmox task failed: %s", st.ExitStatus)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.poll()):
		}
	}
}

// sshKeysParam encodes keys the way the Proxmox API expects for sshkeys: URL-encoded with %20,
// then form-encoded again by the request.
func sshKeysParam(keys string) string {
	return strings.ReplaceAll(url.QueryEscape(keys), "+", "%20")
}

var diskSizeRE = regexp.MustCompile(`(?:^|,)size=(\d+(?:\.\d+)?)([KMGT]?)(?:,|$)`)

// diskGB reads the size of a disk entry like "local-lvm:vm-101-disk-0,size=3584M".
func diskGB(entry string) float64 {
	m := diskSizeRE.FindStringSubmatch(entry)
	if m == nil {
		return 0
	}
	v, _ := strconv.ParseFloat(m[1], 64)
	switch m[2] {
	case "K":
		return v / (1 << 20)
	case "M":
		return v / 1024
	case "T":
		return v * 1024
	case "G":
		return v
	}
	return v / (1 << 30) // bytes
}

// LaunchWithKey clones the template, sets size, network, tag and the admin key, then starts the VM.
func (p *Proxmox) LaunchWithKey(ctx context.Context, name string, n Node, adminPublicKey string) error {
	tplName := p.Templates[n.Image]
	if tplName == "" {
		return fmt.Errorf("no template for %s in environments.proxmox.templates", n.Image)
	}
	all, err := p.resources(ctx)
	if err != nil {
		return err
	}
	tpl := -1
	for _, r := range all {
		if r.Template == 1 && r.Name == tplName && r.Node == p.Node {
			tpl = r.VMID
		}
		if r.Name == name {
			return fmt.Errorf("a VM named %s already exists", name)
		}
	}
	if tpl < 0 {
		return fmt.Errorf("template %s not found on node %s (or the token may not see it)", tplName, p.Node)
	}
	var next json.Number
	if err := p.call(ctx, http.MethodGet, "/cluster/nextid", nil, &next); err != nil {
		return err
	}
	id, err := strconv.Atoi(next.String())
	if err != nil {
		return fmt.Errorf("proxmox nextid: %q", next)
	}
	var upid string
	if err := p.call(ctx, http.MethodPost, p.vmPath(tpl, "/clone"), url.Values{
		"newid": {strconv.Itoa(id)}, "name": {name}, "pool": {p.Pool}, "full": {"1"}, "storage": {p.Storage},
		"description": {"created by itdrills-runner – deleted with itdrills-runner env delete"},
	}, &upid); err != nil {
		return err
	}
	if err := p.task(ctx, upid); err != nil {
		return fmt.Errorf("clone: %w", err)
	}
	if err := p.call(ctx, http.MethodPut, p.vmPath(id, "/config"), url.Values{
		"tags": {Tag}, "cores": {strconv.Itoa(n.CPUs)}, "memory": {strconv.Itoa(n.MemoryGB * 1024)},
		"net0": {"virtio,bridge=" + p.Bridge}, "agent": {"1"}, "ciuser": {Admin}, "ciupgrade": {"0"},
		"sshkeys": {sshKeysParam(adminPublicKey)}, "ipconfig0": {"ip=dhcp"},
	}, nil); err != nil {
		return err
	}
	var conf map[string]any
	if err := p.call(ctx, http.MethodGet, p.vmPath(id, "/config"), nil, &conf); err != nil {
		return err
	}
	for _, disk := range []string{"scsi0", "virtio0", "sata0"} {
		entry, ok := conf[disk].(string)
		if !ok {
			continue
		}
		if diskGB(entry) < float64(n.DiskGB) {
			if err := p.call(ctx, http.MethodPut, p.vmPath(id, "/resize"), url.Values{
				"disk": {disk}, "size": {strconv.Itoa(n.DiskGB) + "G"},
			}, nil); err != nil {
				return err
			}
		}
		break
	}
	if err := p.call(ctx, http.MethodPost, p.vmPath(id, "/status/start"), nil, &upid); err != nil {
		return err
	}
	return p.task(ctx, upid)
}

// Launch is not used for Proxmox: the manager calls LaunchWithKey (see Bootstrapper).
func (p *Proxmox) Launch(context.Context, string, Node, string) error {
	return errors.New("proxmox: use LaunchWithKey")
}

// agent polls a guest-agent endpoint until it answers, for at most p.Wait.
func (p *Proxmox) agent(ctx context.Context, name, path string, form url.Values, out any) error {
	wait := p.Wait
	if wait == 0 {
		wait = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var last error
	for {
		r, err := p.find(ctx, name)
		if err == nil && r == nil {
			return fmt.Errorf("%s: not found in pool %s", name, p.Pool)
		}
		if err == nil {
			if err = p.call(ctx, http.MethodGet, p.vmPath(r.VMID, path), form, out); err == nil {
				return nil
			}
		}
		last = err
		select {
		case <-ctx.Done():
			return fmt.Errorf("guest agent of %s did not answer (qemu-guest-agent in the template?): %w", name, last)
		case <-time.After(p.poll()):
		}
	}
}

// Address asks the guest agent for the first IPv4 address outside loopback.
func (p *Proxmox) Address(ctx context.Context, name string) (string, error) {
	for {
		var out struct {
			Result []struct {
				Name string `json:"name"`
				IPs  []struct {
					Address string `json:"ip-address"`
					Type    string `json:"ip-address-type"`
				} `json:"ip-addresses"`
			} `json:"result"`
		}
		if err := p.agent(ctx, name, "/agent/network-get-interfaces", nil, &out); err != nil {
			return "", err
		}
		for _, iface := range out.Result {
			for _, ip := range iface.IPs {
				addr := net.ParseIP(ip.Address)
				if ip.Type == "ipv4" && addr != nil && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
					return ip.Address, nil
				}
			}
		}
		select { // agent is up, DHCP not yet
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(p.poll()):
		}
	}
}

// fileRead returns a file from inside the VM via the guest agent.
func (p *Proxmox) fileRead(ctx context.Context, name, file string) (string, error) {
	var out struct {
		Content string `json:"content"`
	}
	err := p.agent(ctx, name, "/agent/file-read", url.Values{"file": {file}}, &out)
	return out.Content, err
}

// HostKey waits until cloud-init has finished (it regenerates the host keys on first boot) and then
// reads the VM's Ed25519 host key over the API.
func (p *Proxmox) HostKey(ctx context.Context, name string) (string, error) {
	if _, err := p.fileRead(ctx, name, "/run/cloud-init/result.json"); err != nil {
		return "", fmt.Errorf("cloud-init of %s: %w", name, err)
	}
	content, err := p.fileRead(ctx, name, "/etc/ssh/ssh_host_ed25519_key.pub")
	if err != nil {
		return "", err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(content))
	if err != nil || key.Type() != ssh.KeyAlgoED25519 {
		return "", fmt.Errorf("%s: no Ed25519 host key", name)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), nil
}

// Delete stops and destroys our VM with this name; a VM without pool and tag is never touched.
func (p *Proxmox) Delete(ctx context.Context, name string) error {
	r, err := p.find(ctx, name)
	if err != nil || r == nil {
		return err
	}
	var upid string
	if r.Status == "running" {
		if err := p.call(ctx, http.MethodPost, p.vmPath(r.VMID, "/status/stop"), nil, &upid); err != nil {
			return err
		}
		if err := p.task(ctx, upid); err != nil {
			return fmt.Errorf("stop %s: %w", name, err)
		}
	}
	if err := p.call(ctx, http.MethodDelete, p.vmPath(r.VMID, ""), url.Values{
		"purge": {"1"}, "destroy-unreferenced-disks": {"1"},
	}, &upid); err != nil {
		return err
	}
	return p.task(ctx, upid)
}

// List returns the names of our VMs (pool + tag).
func (p *Proxmox) List(ctx context.Context) ([]string, error) {
	all, err := p.resources(ctx)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, r := range all {
		if p.owned(r) {
			names = append(names, r.Name)
		}
	}
	return names, nil
}

// FreeMemoryGB reports the node's available memory.
func (p *Proxmox) FreeMemoryGB() (float64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var st struct {
		Memory struct {
			Free      float64 `json:"free"`
			Available float64 `json:"available"`
		} `json:"memory"`
	}
	if err := p.call(ctx, http.MethodGet, "/nodes/"+url.PathEscape(p.Node)+"/status", nil, &st); err != nil {
		return 0, err
	}
	free := st.Memory.Available
	if free == 0 {
		free = st.Memory.Free
	}
	return free / (1 << 30), nil
}
