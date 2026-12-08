// The cgo resolver used by SPNEGO's CNAME lookup adds happens-before edges
// that hide the race from the detector.
//go:debug netdns=go

// Copyright 2026 goipa Authors.
// Use of this source code is governed by a BSD style
// license that can be found in the LICENSE file.

package ipa

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Run with -race: replacing the Kerberos client must not race with an rpc
// still inside SPNEGO on the old one.
func TestSetKrbClientConcurrentWithSPNEGO(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"result":{"summary":"ok"}}`))
	}))
	defer srv.Close()

	c := NewClientCustomHttp(strings.TrimPrefix(srv.URL, "https://"), "EXAMPLE.COM", srv.Client())
	newKrb := func() *client.Client { return client.NewWithPassword("u", "EXAMPLE.COM", "pw", config.New()) }
	c.setKrbClient(newKrb())

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				// No KDC: SPNEGO fails, but only after reading the client's credentials.
				_, _ = c.rpc(context.Background(), "ping", nil, nil)
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for {
		select {
		case <-done:
			c.setKrbClient(nil)
			return
		default:
			c.setKrbClient(newKrb())
		}
	}
}

func TestLoginKeytab_NoCanonicalize(t *testing.T) {
	c := NewClient("h", "EXAMPLE.COM")
	c.krb5Data = "[libdefaults]\n default_realm = EXAMPLE.COM\n canonicalize = true\n"
	cl, err := c.keytabClient(keytab.New(), "u")
	if err != nil {
		t.Fatal(err)
	}
	if cl.Config.LibDefaults.Canonicalize {
		t.Fatal("canonicalize must be off for keytab login")
	}
}

func TestCanonicalNameError(t *testing.T) {
	base := errors.New("CName in response does not match what was requested")
	err := canonicalNameError("alias", base)
	if !errors.Is(err, base) || !strings.Contains(err.Error(), `"alias"`) {
		t.Fatalf("got %v", err)
	}
	other := errors.New("other")
	if canonicalNameError("a", other) != other || canonicalNameError("a", nil) != nil {
		t.Fatal("unrelated errors must pass through")
	}
}

// fakeKDC answers every TCP request with a KRB-ERROR of code and counts them.
func fakeKDC(t *testing.T, code int32) (addr string, requests *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	krbErr := messages.NewKRBError(types.PrincipalName{}, "EXAMPLE.COM", code, "")
	reply, err := krbErr.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	requests = new(atomic.Int32)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var n uint32
			if binary.Read(conn, binary.BigEndian, &n) == nil {
				if _, err := io.ReadFull(conn, make([]byte, n)); err == nil {
					requests.Add(1)
					_, _ = conn.Write(binary.BigEndian.AppendUint32(nil, uint32(len(reply))))
					_, _ = conn.Write(reply)
				}
			}
			conn.Close()
		}
	}()
	return ln.Addr().String(), requests
}

func TestRemoteLoginExpiredByKDC(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-IPA-Rejection-Reason", "invalid-password")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")

	for _, tc := range []struct {
		name     string
		realm    string
		probe    int32 // the KDC's answer to the AS-REQ without preauth
		changepw error // the kadmin/changepw exchange with the password
		want     error
		exchange bool
	}{
		{"expired, right password", "EXAMPLE.COM", errorcode.KDC_ERR_KEY_EXPIRED, nil, ErrExpiredPassword, true},
		{"expired, wrong password", "EXAMPLE.COM", errorcode.KDC_ERR_KEY_EXPIRED, errors.New("KDC_ERR_PREAUTH_FAILED"), ErrInvalidPassword, true},
		{"not expired", "EXAMPLE.COM", errorcode.KDC_ERR_PREAUTH_REQUIRED, nil, ErrInvalidPassword, false},
		{"locked", "EXAMPLE.COM", errorcode.KDC_ERR_CLIENT_REVOKED, nil, ErrInvalidPassword, false},
		{"no realm", "", errorcode.KDC_ERR_KEY_EXPIRED, nil, ErrInvalidPassword, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kdc, requests := fakeKDC(t, tc.probe)
			exchanged := false
			orig := kdcExchange
			kdcExchange = func(cl *client.Client, realm string, req messages.ASReq, _ int) (messages.ASRep, error) {
				exchanged = true
				if got := req.ReqBody.SName.PrincipalNameString(); got != "kadmin/changepw" {
					t.Errorf("exchange for %s", got)
				}
				if cl.Credentials.UserName() != "u" || realm != tc.realm {
					t.Errorf("exchange as %s@%s", cl.Credentials.UserName(), realm)
				}
				return messages.ASRep{}, tc.changepw
			}
			defer func() { kdcExchange = orig }()

			c := NewClientCustomHttp(host, tc.realm, srv.Client())
			c.krb5Data = "[libdefaults]\n default_realm = EXAMPLE.COM\n[realms]\n EXAMPLE.COM = {\n  kdc = " + kdc + "\n }\n"
			if err := c.RemoteLogin("u", "pw"); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if exchanged != tc.exchange {
				t.Fatalf("changepw exchange = %v, want %v", exchanged, tc.exchange)
			}
			want := int32(1)
			if tc.realm == "" {
				want = 0
			}
			if got := requests.Load(); got != want {
				t.Fatalf("%d KDC requests, want %d", got, want)
			}
		})
	}
}

func TestKDCKeyExpiredUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	cfg, err := loadKrb5ConfigData([]byte("[realms]\n EXAMPLE.COM = {\n  kdc = " + addr + "\n }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if kdcKeyExpired(context.Background(), cfg, "EXAMPLE.COM", messages.ASReq{}) {
		t.Fatal("unreachable KDC reported expired")
	}
}
