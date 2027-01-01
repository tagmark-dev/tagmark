// Package sender is the only part of the client that uses the network. It
// ships the queued events to the service and keeps a few canaries ready for
// the next sessions. It sees only what hooks put in the queue: metadata.
package sender

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/tagmark-dev/tagmark/internal/hook"
	"github.com/tagmark-dev/tagmark/internal/state"
)

const (
	// PoolTarget is how many canaries to keep ready. A session takes one
	// without the network; the sender it starts tops the pool up again.
	PoolTarget = 5
	batchSize  = 200
)

// Result is what one run did.
type Result struct {
	Sent, Refused, Minted int
	// Stale is events deleted unsent: queued under an org this machine no
	// longer reports to, by a hook that was running when the org changed.
	Stale int
	Busy  bool // another sender was already running
}

// ValidateURL checks the service address. The API key travels with every
// request, so plain HTTP is allowed only to this machine.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("the API URL is not a URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("the API URL must be a plain address, without credentials or a query")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return errors.New("the API URL must use https (http is allowed only for localhost)")
	}
	return errors.New("the API URL must use https")
}

type client struct {
	cfg     state.Config
	http    *http.Client
	version string
}

func (c *client) post(ctx context.Context, path string, body, into any) (int, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	return c.do(ctx, http.MethodPost, path, bytes.NewReader(b), into)
}

func (c *client) do(ctx context.Context, method, path string, body io.Reader, into any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.cfg.APIURL, "/")+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "tagmark/"+c.version)
	resp, err := c.http.Do(req)
	if err != nil {
		// The transport's error can quote the URL; the cause is enough.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, fmt.Errorf("the service is unreachable: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode/100 == 2 && into != nil {
		if err := json.Unmarshal(data, into); err != nil {
			return resp.StatusCode, errors.New("the service sent a reply that is not JSON")
		}
	}
	return resp.StatusCode, nil
}

func newClient(cfg state.Config, version string) *client {
	return &client{cfg: cfg, version: version, http: &http.Client{
		Timeout: 10 * time.Second,
		// Never follow a redirect: the key goes to the configured host only.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// ErrKeyRefused is the service's own answer that it does not accept the key
// (for one, a dashboard key given as a client key). It is never returned for
// a service that could not be reached.
var ErrKeyRefused = errors.New("the service did not accept the API key")

// Org asks the service which org cfg's key belongs to. The answer is an
// opaque ID. It sends the key and nothing about this machine.
func Org(ctx context.Context, cfg state.Config, version string) (string, error) {
	if err := ValidateURL(cfg.APIURL); err != nil {
		return "", err
	}
	var reply struct {
		OrgID string `json:"org_id"`
	}
	status, err := newClient(cfg, version).do(ctx, http.MethodGet, "/v1/org", nil, &reply)
	switch {
	case err != nil:
		return "", err
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "", ErrKeyRefused
	case status != http.StatusOK || reply.OrgID == "":
		return "", fmt.Errorf("the service did not say which org the key belongs to (status %d)", status)
	}
	return reply.OrgID, nil
}

// Run ships the queue, refills the canary pool and tidies old files. It is
// safe to run at any time; only one runs at once.
func Run(ctx context.Context, dir state.Dir, version string) (Result, error) {
	var res Result
	if cfg, err := dir.LoadConfig(); err != nil {
		return res, err
	} else if !cfg.Ready() {
		return res, errors.New("this machine is not set up; run `tagmark init`")
	}
	unlock, ok := dir.Lock(2 * time.Minute)
	if !ok {
		res.Busy = true
		return res, nil
	}
	defer unlock()
	// Read the settings only now. `init` changes them under this lock; a
	// copy read before it could send the new org's events with the old key.
	cfg, err := dir.LoadConfig()
	if err != nil {
		return res, err
	}
	if !cfg.Ready() {
		return res, errors.New("this machine is not set up; run `tagmark init`")
	}
	if err := ValidateURL(cfg.APIURL); err != nil {
		return res, err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	c := newClient(cfg, version)

	if err := c.drain(ctx, dir, &res); err != nil {
		return res, err
	}
	dir.KeepPool(cfg.Epoch)
	for dir.PoolSize() < PoolTarget {
		var m state.Canary
		status, err := c.post(ctx, "/v1/canaries", map[string]string{"kind": "session"}, &m)
		if err != nil {
			return res, err
		}
		if status != http.StatusCreated || m.ID == "" || m.URL == "" {
			return res, fmt.Errorf("the service refused to mint a canary (status %d)", status)
		}
		m.Epoch = cfg.Epoch // whose it is; an older hook must not use or delete it
		if err := dir.AddToPool(m); err != nil {
			return res, err
		}
		res.Minted++
	}
	dir.Prune(time.Now())
	// A hook that queued an event while this ran found the lock taken and
	// left the event to this run. Look once more before letting go.
	return res, c.drain(ctx, dir, &res)
}

var errTooLarge = errors.New("the batch is too large for the service")

// drain ships the queue in batches until it is empty. A few rounds, so
// events queued meanwhile also go out.
func (c *client) drain(ctx context.Context, dir state.Dir, res *Result) error {
	size := batchSize
	for round := 0; round < 40; round++ {
		batch, stale := dir.QueueFor(c.cfg.Epoch, size)
		res.Stale += stale
		if len(batch) == 0 {
			return nil
		}
		err := c.ship(ctx, dir, batch, res)
		switch {
		case errors.Is(err, errTooLarge) && len(batch) > 1:
			size = len(batch) / 2
		case errors.Is(err, errTooLarge):
			// One event the service will never take, whatever the batch.
			dir.SetAside(batch[0].Path)
			res.Refused++
		case err != nil:
			return err
		}
	}
	return nil
}

func (c *client) ship(ctx context.Context, dir state.Dir, batch []state.Queued, res *Result) error {
	events := make([]state.Event, len(batch))
	for i, q := range batch {
		ev := q.Event
		// Re-scrub names before sending so events queued by an older client
		// before an upgrade still obey the current redaction rules.
		hook.CleanNames(&ev)
		events[i] = ev
	}
	var reply struct {
		Rejected []struct {
			ID string `json:"id"`
		} `json:"rejected"`
	}
	status, err := c.post(ctx, "/v1/events", map[string]any{
		"client_version": c.version,
		"machine_id":     c.cfg.MachineID,
		"events":         events,
	}, &reply)
	if err != nil {
		return err
	}
	switch {
	case status == http.StatusOK:
		refused := map[string]bool{}
		for _, r := range reply.Rejected {
			refused[r.ID] = true
		}
		for _, q := range batch {
			if refused[q.Event.ID] {
				dir.SetAside(q.Path)
				res.Refused++
			} else if err := os.Remove(q.Path); err == nil {
				res.Sent++
			}
		}
		return nil
	case status == http.StatusRequestEntityTooLarge:
		return errTooLarge
	case status == http.StatusBadRequest:
		// The service will never take this batch as it is. Set it aside so
		// it does not block everything behind it.
		for _, q := range batch {
			dir.SetAside(q.Path)
			res.Refused++
		}
		return nil
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return errors.New("the service did not accept the API key; run `tagmark init` with a current key")
	}
	// Anything else: keep the queue and try again next time.
	return fmt.Errorf("the service answered with status %d", status)
}
