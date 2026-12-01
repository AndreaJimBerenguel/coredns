// Package doh3 forwards DNS queries to upstream DNS-over-HTTPS resolvers over HTTP/3 (DoH3, RFC 8484 over QUIC).
package doh3

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/debug"
	"github.com/coredns/coredns/plugin/pkg/doh"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	pkgtls "github.com/coredns/coredns/plugin/pkg/tls"
	"github.com/coredns/coredns/request"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var log = clog.NewWithPlugin("doh3")

const defaultTimeout = 5 * time.Second

// DoH3 forwards queries for the zone in from to the upstream DoH3 resolvers, trying them in order.
type DoH3 struct {
	Next plugin.Handler

	from      string
	upstreams []*upstream
	bootstrap []string
	timeout   time.Duration
}

type upstream struct {
	url       string
	transport *http3.Transport
	client    *http.Client
}

func newUpstream(url, serverName string, bootstrap []string) *upstream {
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:   serverName,
			KeyLogWriter: pkgtls.KeyLogWriter(),
		},
		QUICConfig: &quic.Config{KeepAlivePeriod: 15 * time.Second},
	}
	if len(bootstrap) > 0 {
		// Dial the bootstrap IPs instead of resolving the upstream host name.
		tr.Dial = func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var errs []error
			for _, ip := range bootstrap {
				conn, err := quic.DialAddrEarly(ctx, net.JoinHostPort(ip, port), tlsCfg, cfg)
				if err == nil {
					return conn, nil
				}
				errs = append(errs, err)
			}
			return nil, errors.Join(errs...)
		}
	}
	return &upstream{url: url, transport: tr, client: &http.Client{Transport: tr}}
}

// ServeDNS implements the plugin.Handler interface.
func (d *DoH3) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	state := request.Request{W: w, Req: r}
	if !plugin.Name(d.from).Matches(state.Name()) {
		return plugin.NextOrFailure(d.Name(), d.Next, ctx, w, r)
	}

	var errs []error
	for _, u := range d.upstreams {
		ret, err := d.query(ctx, u, r)
		if err != nil {
			log.Debugf("%s: %v", u.url, err)
			errs = append(errs, fmt.Errorf("%s: %w", u.url, err))
			continue
		}
		if !state.Match(ret) {
			debug.Hexdumpf(ret, "Wrong reply for id: %d, %s %d", ret.Id, state.QName(), state.QType())
			formerr := new(dns.Msg)
			formerr.SetRcode(r, dns.RcodeFormatError)
			w.WriteMsg(formerr)
			return 0, nil
		}
		w.WriteMsg(ret)
		return 0, nil
	}
	return dns.RcodeServerFailure, plugin.Error(d.Name(), errors.Join(errs...))
}

// query sends r to u as an RFC 8484 POST request and returns the reply with r's ID.
func (d *DoH3) query(ctx context.Context, u *upstream, r *dns.Msg) (*dns.Msg, error) {
	// RFC 8484 4.1: use ID 0 on the wire, it's restored below.
	m := r.Copy()
	m.Id = 0
	buf, err := m.Pack()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", doh.MimeType)
	req.Header.Set("Accept", doh.MimeType)

	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize))
	if err != nil {
		return nil, err
	}
	ret := new(dns.Msg)
	if err := ret.Unpack(body); err != nil {
		return nil, err
	}
	ret.Id = r.Id
	return ret, nil
}

// OnShutdown closes the QUIC connections to the upstreams.
func (d *DoH3) OnShutdown() error {
	for _, u := range d.upstreams {
		u.transport.Close()
	}
	return nil
}

// Name implements the plugin.Handler interface.
func (d *DoH3) Name() string { return "doh3" }
