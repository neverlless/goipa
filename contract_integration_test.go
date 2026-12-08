//go:build integration

// Copyright 2026 goipa Authors. All rights reserved.
// Use of this source code is governed by a BSD style
// license that can be found in the LICENSE file.

package ipa_test

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/neverlless/goipa"
	"github.com/neverlless/goipa/ipatest"
)

func init() { extraBackends = realBackends }

var (
	realOnce sync.Once
	realB    backend
	realSkip string
)

// realBackends connects once per test binary: a wrong IPA_ADMIN_PASS must
// cost one failed login, not one per test (FreeIPA locks at 6).
func realBackends(t *testing.T) []backend {
	realOnce.Do(func() { realB, realSkip = connectReal() })
	if realSkip != "" {
		// In CI a missing server is a broken nightly, not a reason to skip.
		if os.Getenv("CI") != "" {
			t.Fatal("real FreeIPA unavailable: " + realSkip)
		}
		t.Run("freeipa", func(t *testing.T) { t.Skip(realSkip) })
		return nil
	}
	return []backend{realB}
}

func connectReal() (backend, string) {
	pass := getenv("IPA_ADMIN_PASS", "")
	if pass == "" {
		return backend{}, "IPA_ADMIN_PASS not set"
	}
	ca, err := os.ReadFile("/etc/ipa/ca.crt")
	if err != nil {
		return backend{}, "/etc/ipa/ca.crt missing"
	}
	def := ipa.NewDefaultClient()
	if def.Host() == "" {
		return backend{}, "/etc/ipa/default.conf missing"
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	hc := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
	}
	if dir := os.Getenv("IPATEST_RECORD"); dir != "" {
		hc.Transport = ipatest.NewRecorder(hc.Transport, dir)
	}
	b := backend{name: "freeipa", host: def.Host(), realm: def.Realm(), http: hc}
	b.admin = b.client()
	if err := b.admin.RemoteLogin(getenv("IPA_ADMIN_USER", "admin"), pass); err != nil {
		return backend{}, "admin login failed: " + err.Error()
	}
	return b, ""
}

// TestKDCPasswordExpired pins what RemoteLogin falls back on when IPA calls an
// expired password invalid (neverlless/mokey#100): the KDC reports
// KDC_ERR_KEY_EXPIRED after `ipa passwd`, and only for the right password.
func TestKDCPasswordExpired(t *testing.T) {
	for _, b := range realBackends(t) {
		uid := newUserWithPassword(t, b, goodPW)
		c := b.client()
		if ipa.KDCPasswordExpired(c, uid, goodPW) {
			t.Fatal("fresh password reported expired")
		}
		const reset = "Reset-Passw0rd-7"
		if _, err := b.admin.RPC("passwd", []string{uid, reset}, nil); err != nil {
			t.Fatal(err)
		}
		if !ipa.KDCPasswordExpired(c, uid, reset) {
			t.Error("admin-reset password not reported expired")
		}
		if ipa.KDCPasswordExpired(c, uid, "wrong") {
			t.Error("wrong password reported expired")
		}
		wantIs(t, c.RemoteLogin(uid, reset), ipa.ErrExpiredPassword)
		wantIs(t, c.RemoteLogin(uid, "wrong"), ipa.ErrInvalidPassword)
	}
}
