package founding

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"myu/server/internal/agentclient"
	"myu/server/internal/myucore"
)

type Member struct {
	Handle  string `json:"handle"`
	RootKey string `json:"rootKey"`
}
type Roster map[string]Member

func (r Roster) Validate() error {
	roots, handles := map[string]bool{}, map[string]bool{}
	for _, role := range Roles {
		m := r[role]
		parsed, err := myucore.ParseHandle(m.Handle, false)
		if err != nil || parsed.Kind != "domain" || parsed.Normalized != m.Handle || handles[m.Handle] || roots[m.RootKey] {
			return fmt.Errorf("invalid or duplicate member %s", role)
		}
		if _, err = myucore.DecodePublicKey(m.RootKey); err != nil {
			return fmt.Errorf("invalid root for %s", role)
		}
		handles[m.Handle], roots[m.RootKey] = true, true
	}
	if len(r) != len(Roles) {
		return errors.New("unexpected network member")
	}
	return nil
}

// Home requests use a private Unix socket. Sign against the real HTTPS
// origin, then route to the local daemon just as the exe.dev proxy does.
// All peer traffic uses the normal public-address-only resolver.
type ownerTransport struct {
	home  string
	peers http.RoundTripper
	local http.RoundTripper
}

func (t ownerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host == t.home {
		local := req.Clone(req.Context())
		local.URL.Scheme = "http"
		return t.local.RoundTrip(local)
	}
	return t.peers.RoundTrip(req)
}

func Client(id agentclient.IdentityFile) (*agentclient.Client, error) {
	if id.HomeBaseURL != "https://"+id.Handle || id.AllowLocalHTTP {
		return nil, errors.New("expected an HTTPS home node")
	}
	c := myucore.NewSSRFSafeHTTPClient(myucore.SSRFConfig{})
	c.Transport = ownerTransport{id.Handle, c.Transport, &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/run/myud/owner.sock")
	}}}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return agentclient.NewClient(&id, myucore.NewManifestResolverWithClient(c, false, 5*time.Minute))
}

// Check the identity and endpoint before each exchange. The client reuses
// this verified manifest for the signed request within this short run.
func (a *Agent) verify(ctx context.Context, role string) error {
	p := a.Network[role]
	m, err := a.Client.FetchManifest(ctx, p.Handle)
	if err != nil {
		return err
	}
	kind := myucore.NodeKindPerson
	if role == "books" {
		kind = myucore.NodeKindService
	}
	if m.RootKey != p.RootKey || m.Endpoint != "https://"+p.Handle+"/myu" || m.Kind != kind {
		return fmt.Errorf("identity mismatch for %s", role)
	}
	return nil
}
