package webui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"myu/server/internal/httpapi"
	"myu/server/internal/myucore"
	"myu/server/internal/store"
)

type updateDetail struct {
	Event    store.UpdateEvent
	Doc      myucore.Doc
	Thread   *httpapi.ThreadDoc
	Error    string
	CanReply bool
	Draft    string
}

// Fetch only on an explicit owner action. The recorded signer must still own
// the handle, and neither a ping nor a submitted form supplies the endpoint.
func (u *UI) fetchUpdate(ctx context.Context, ev store.UpdateEvent) (myucore.Doc, string, error) {
	var doc myucore.Doc
	path, err := myucore.NormalizePath(ev.DocPath)
	if err != nil || ev.DocPath != path {
		return doc, "", errors.New("invalid update path")
	}
	if ev.LocalThread {
		doc, err = u.srv.Store.GetDocRaw(ctx, path, 0)
		return doc, "", err
	}
	if blocked, err := u.srv.Store.IsBlocked(ctx, ev.PeerRootKey); err != nil || blocked {
		return doc, "", errors.New("peer unavailable")
	}
	m, err := u.srv.Resolver.Resolve(ctx, ev.PeerHandle)
	if err != nil || m.RootKey != ev.PeerRootKey {
		return doc, "", errors.New("peer identity changed")
	}
	target, err := url.Parse(m.Endpoint)
	if err != nil {
		return doc, "", err
	}
	target.Path = strings.TrimSuffix(target.Path, "/") + "/docs" + path
	target.RawPath = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return doc, "", err
	}
	cfg := u.srv.Store.Config()
	key, err := cfg.ServerDevicePrivateKey()
	if err != nil {
		return doc, "", err
	}
	if err := myucore.SignHTTPRequest(req, cfg.Handle, cfg.ServerKeyID, key, nil, time.Now().UTC(), ""); err != nil {
		return doc, "", err
	}
	client := *u.srv.Resolver.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return doc, "", err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return doc, "", fmt.Errorf("document returned %d", res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&doc); err != nil || doc.Path != path {
		return doc, "", errors.New("unexpected document")
	}
	return doc, m.Endpoint, nil
}

func (u *UI) handleOpenUpdate(w http.ResponseWriter, r *http.Request, _ store.BrowserSession) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "Invalid update", 400)
		return
	}
	ctx := r.Context()
	ev, err := u.srv.Store.GetUpdate(ctx, id)
	if err != nil {
		http.Error(w, "Update unavailable", 404)
		return
	}
	d := updateDetail{Event: ev, Draft: r.PostFormValue("reply")}
	defer func() { u.render(w, "update_detail", d) }()
	doc, endpoint, err := u.fetchUpdate(ctx, ev)
	if err != nil {
		d.Error = "This item is unavailable. It may have moved or your access may have changed."
		return
	}
	d.Doc = doc
	var thread httpapi.ThreadDoc
	if ev.Reason != "message" || json.Unmarshal([]byte(doc.Body), &thread) != nil || thread.ThreadID == "" || doc.Path != "/threads/"+thread.ThreadID+".json" {
		return
	}
	d.Thread = &thread
	d.CanReply = !ev.LocalThread || (doc.ACL != nil && slices.Contains(doc.ACL.AllowRootKeys, ev.PeerRootKey))
	if !d.CanReply || strings.TrimSpace(d.Draft) == "" {
		return
	}
	text := strings.TrimSpace(d.Draft)
	if ev.LocalThread {
		err = u.srv.ReplyLocal(ctx, thread.ThreadID, ev.PeerRootKey, text)
	} else {
		err = u.srv.SendSignedInteract(ctx, endpoint, myucore.InteractRequest{Type: "message", ThreadID: thread.ThreadID, Text: text})
	}
	if err != nil {
		d.Error = "Reply could not be confirmed. Refresh the conversation before retrying."
		return
	}
	d.Draft = ""
	doc, _, err = u.fetchUpdate(ctx, ev)
	if err != nil || json.Unmarshal([]byte(doc.Body), &thread) != nil {
		d.Error = "Reply sent. Reopen this conversation to load the latest messages."
	}
}
