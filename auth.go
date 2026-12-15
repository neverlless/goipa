// Copyright 2015 Andrew E. Bruno. All rights reserved.
// Copyright 2026 goipa Authors.
// Use of this source code is governed by a BSD style
// license that can be found in the LICENSE file.

package ipa

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
)

// Return current FreeIPA sessionID
func (c *Client) SessionID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionID
}

// SetSessionID restores a session saved from SessionID (for example in a web
// session store) on any client. An empty string clears it.
func (c *Client) SetSessionID(sessionID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessionID = sessionID
}

// setKrbClient destroys the replaced client: gokrb5 runs a renewal goroutine
// per login and keeps the key material.
func (c *Client) setKrbClient(cl *client.Client) {
	c.krbMu.Lock()
	defer c.krbMu.Unlock()
	c.mu.Lock()
	old := c.krbClient
	c.krbClient = cl
	c.mu.Unlock()
	if old != nil {
		old.Destroy()
	}
}

// Clears out FreeIPA session id and the credentials kept by
// WithPasswordRelogin, so the Client does not log back in on its own.
func (c *Client) ClearSession() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessionID = ""
	c.reloginUser, c.reloginPass = "", ""
}

// Set stick sessions.
func (c *Client) StickySession(enable bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sticky = enable
}

// Set FreeIPA sessionID from http response cookie
func (c *Client) setSessionID(res *http.Response) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.setSessionIDLocked(res)
}

// setSessionIDLocked is setSessionID with c.mu held.
func (c *Client) setSessionIDLocked(res *http.Response) error {
	if !c.sticky {
		return nil
	}

	// Other cookies (e.g. a load balancer's) may come first and are not ours to reject.
	for _, cookie := range res.Cookies() {
		if cookie.Name != "ipa_session" {
			continue
		}
		// FreeIPA's logout cookie deletes ipa_session; its exact form was not captured.
		if cookie.Value == "" || cookie.MaxAge < 0 || (!cookie.Expires.IsZero() && cookie.Expires.Before(time.Now())) {
			c.sessionID = ""
			continue
		}
		if len(cookie.Value) != 32 && !strings.HasPrefix(cookie.Value, "MagBearerToken") {
			return errors.New("invalid set-cookie header")
		}
		if cookie.Value == "MagBearerToken=" { // FreeIPA's logout cookie
			c.sessionID = ""
			continue
		}
		c.sessionID = cookie.Value
	}

	return nil
}

// Login to FreeIPA using web API with uid/passwd and set the FreeIPA session
// id on the client for subsequent requests.
func (c *Client) RemoteLogin(uid, passwd string) error {
	return c.RemoteLoginContext(context.Background(), uid, passwd)
}

// RemoteLoginContext is like RemoteLogin but bounds the request with ctx.
func (c *Client) RemoteLoginContext(ctx context.Context, uid, passwd string) error {
	return c.remoteLogin(ctx, uid, passwd, false)
}

// errReloginCleared means the credentials of a re-login were cleared or
// replaced while it ran, so its session is dropped.
var errReloginCleared = errors.New("ipa: re-login credentials changed during login")

func (c *Client) remoteLogin(ctx context.Context, uid, passwd string, relogin bool) error {
	ipaURL := fmt.Sprintf("https://%s/ipa/session/login_password", c.host)

	form := url.Values{"user": {uid}, "password": {passwd}}
	req, err := http.NewRequestWithContext(ctx, "POST", ipaURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", fmt.Sprintf("https://%s/ipa", c.host))

	res, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	if res.StatusCode == 401 && res.Header.Get("X-IPA-Rejection-Reason") == "password-expired" {
		return ErrExpiredPassword
	}

	if res.StatusCode == 401 && res.Header.Get("X-IPA-Rejection-Reason") == "invalid-password" {
		// IPA reports an expired password as invalid when kinit fails on
		// kadmin/changepw (FAST armor, enterprise principal): neverlless/mokey#100.
		if c.kdcPasswordExpired(ctx, uid, passwd) {
			return ErrExpiredPassword
		}
		return ErrInvalidPassword
	}

	if res.StatusCode == 401 {
		return ErrUnauthorized
	}

	if res.StatusCode != 200 {
		return newFormHTTPError("IPA login failed", res)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if relogin && (c.reloginUser != uid || c.reloginPass != passwd) { // ClearSession ran meanwhile
		return errReloginCleared
	}
	if err = c.setSessionIDLocked(res); err != nil {
		return err
	}
	if c.relogin {
		c.reloginUser, c.reloginPass = uid, passwd
	}
	return nil
}

// krb5Config returns the client's Kerberos configuration: WithKrb5ConfigData,
// else WithKrb5Config, else DefaultKerbConf.
func (c *Client) krb5Config() (*config.Config, error) {
	switch {
	case c.krb5Data != "":
		return loadKrb5ConfigData([]byte(c.krb5Data))
	case c.krb5Path != "":
		return loadKrb5Config(c.krb5Path)
	}
	return loadKrb5Config(DefaultKerbConf)
}

// kdcExchange is a variable so tests can stub the KDC.
var kdcExchange = (*client.Client).ASExchange

// kdcPasswordExpired reports whether passwd is uid's right but expired
// password. The KDC answers KDC_ERR_KEY_EXPIRED before it checks preauth, so
// that answer is trusted only once an AS-REQ for kadmin/changepw, which an
// expired key may still get, proves the password.
// shortcut: the changepw exchange ignores ctx (gokrb5 takes none) and relies
// on gokrb5's 5 s KDC timeouts; pass ctx if gokrb5 ever accepts one.
func (c *Client) kdcPasswordExpired(ctx context.Context, uid, passwd string) bool {
	if c.realm == "" {
		return false
	}
	cfg, err := c.krb5Config()
	if err != nil {
		return false
	}
	cfg.LibDefaults.Forwardable = false // MIT never asks forwardable for a password change
	cl := client.NewWithPassword(uid, c.realm, passwd, cfg)
	defer cl.Destroy()
	req, err := messages.NewASReqForTGT(c.realm, cfg, cl.Credentials.CName())
	if err != nil || !kdcKeyExpired(ctx, cfg, c.realm, req) {
		return false
	}
	req, err = messages.NewASReqForChgPasswd(c.realm, cfg, cl.Credentials.CName())
	if err != nil {
		return false
	}
	_, err = kdcExchange(cl, c.realm, req, 0)
	return err == nil
}

// kdcKeyExpired sends req without preauth and reports whether the KDC answers
// KDC_ERR_KEY_EXPIRED. Unlike a gokrb5 login it never retries with the
// password, so a wrong password does not count again towards the lockout.
func kdcKeyExpired(ctx context.Context, cfg *config.Config, realm string, req messages.ASReq) bool {
	b, err := req.Marshal()
	if err != nil {
		return false
	}
	_, kdcs, err := cfg.GetKDCs(realm, true)
	if err != nil {
		return false
	}
	for _, kdc := range kdcs {
		if rb, err := kdcTCP(ctx, kdc, b); err == nil {
			var e messages.KRBError
			return e.Unmarshal(rb) == nil && e.ErrorCode == errorcode.KDC_ERR_KEY_EXPIRED
		}
	}
	return false
}

// kdcTCP sends one length-prefixed Kerberos message (RFC 4120 7.2.2).
func kdcTCP(ctx context.Context, addr string, b []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b)))); err != nil { // #nosec G115 -- an AS-REQ is a few hundred bytes
		return nil, err
	}
	if _, err := conn.Write(b); err != nil {
		return nil, err
	}
	var n uint32
	if err := binary.Read(conn, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n > 1<<16 {
		return nil, errors.New("ipa: KDC reply too large")
	}
	rb := make([]byte, n)
	_, err = io.ReadFull(conn, rb)
	return rb, err
}

var errNoRealm = errors.New("ipa: realm is required for Kerberos login")

func (c *Client) krbLogin(cl *client.Client) error {
	if err := cl.Login(); err != nil {
		return err
	}
	c.setKrbClient(cl)
	return nil
}

// dropRelogin forgets the stored credentials if they are still uid/passwd.
func (c *Client) dropRelogin(uid, passwd string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reloginUser == uid && c.reloginPass == passwd {
		c.reloginUser, c.reloginPass = "", ""
	}
}

// Login to FreeIPA using local kerberos login username and password
func (c *Client) Login(username, password string) error {
	if c.realm == "" {
		return errNoRealm
	}
	cfg, err := c.krb5Config()
	if err != nil {
		return err
	}
	return c.krbLogin(client.NewWithPassword(username, c.realm, password, cfg))
}

// Login to FreeIPA using local kerberos login with keytab and username
func (c *Client) LoginWithKeytab(ktab, username string) error {
	kt, err := keytab.Load(ktab)
	if err != nil {
		return err
	}
	return c.loginKeytab(kt, username)
}

// LoginWithKeytabData is like LoginWithKeytab but takes the keytab contents,
// for containers and secret stores that have no file to point at.
func (c *Client) LoginWithKeytabData(ktab []byte, username string) error {
	kt := keytab.New()
	if err := kt.Unmarshal(ktab); err != nil {
		return fmt.Errorf("ipa: invalid keytab: %w", err)
	}
	return c.loginKeytab(kt, username)
}

func (c *Client) loginKeytab(kt *keytab.Keytab, username string) error {
	if c.realm == "" {
		return errNoRealm
	}
	cl, err := c.keytabClient(kt, username)
	if err != nil {
		return err
	}
	return canonicalNameError(username, c.krbLogin(cl))
}

func canonicalNameError(username string, err error) error {
	if err != nil && strings.Contains(err.Error(), "CName in response does not match") {
		return fmt.Errorf("ipa: the KDC answered for another name than %q (principal alias with canonicalization); log in with the canonical principal: %w", username, err)
	}
	return err
}

func (c *Client) keytabClient(kt *keytab.Keytab, username string) (*client.Client, error) {
	cfg, err := c.krb5Config()
	if err != nil {
		return nil, err
	}
	// gokrb5 rejects an AS-REP whose CName differs from the request; without
	// the canonicalize option an RFC 6806 KDC answers with the requested alias.
	cfg.LibDefaults.Canonicalize = false
	return client.NewWithKeytab(username, c.realm, kt, cfg), nil
}

// Login to FreeIPA using credentials cache
func (c *Client) LoginFromCCache(cpath string) error {
	ccache, err := credentials.LoadCCache(cpath)
	if err != nil {
		return err
	}
	return c.loginCCache(ccache)
}

// LoginFromCCacheData is like LoginFromCCache but takes the credentials cache
// contents.
func (c *Client) LoginFromCCacheData(ccache []byte) error {
	cc := new(credentials.CCache)
	if err := cc.Unmarshal(ccache); err != nil {
		return fmt.Errorf("ipa: invalid ccache: %w", err)
	}
	return c.loginCCache(cc)
}

func (c *Client) loginCCache(ccache *credentials.CCache) error {
	cfg, err := c.krb5Config()
	if err != nil {
		return err
	}
	cl, err := client.NewFromCCache(ccache, cfg, client.AssumePreAuthentication(true))
	if err != nil {
		return err
	}
	return c.krbLogin(cl)
}
