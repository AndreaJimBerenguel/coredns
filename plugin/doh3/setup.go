package doh3

import (
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
)

func init() { plugin.Register("doh3", setup) }

func setup(c *caddy.Controller) error {
	d, err := parseDoH3(c)
	if err != nil {
		return plugin.Error("doh3", err)
	}

	c.OnShutdown(d.OnShutdown)

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		d.Next = next
		return d
	})
	return nil
}

func parseDoH3(c *caddy.Controller) (*DoH3, error) {
	d := &DoH3{timeout: defaultTimeout}
	if !c.Next() {
		return nil, c.ArgErr()
	}
	if !c.NextArg() {
		return nil, c.ArgErr()
	}
	origs := plugin.OriginsFromArgsOrServerBlock([]string{c.Val()}, c.ServerBlockKeys)
	if len(origs) == 0 {
		return nil, c.ArgErr()
	}
	d.from = origs[0]

	urls := c.RemainingArgs()
	if len(urls) == 0 {
		return nil, c.ArgErr()
	}

	for c.NextBlock() {
		switch c.Val() {
		case "bootstrap":
			ips := c.RemainingArgs()
			if len(ips) == 0 {
				return nil, c.ArgErr()
			}
			for _, ip := range ips {
				if net.ParseIP(ip) == nil {
					return nil, c.Errf("bootstrap: %q is not an IP address", ip)
				}
			}
			d.bootstrap = ips
		case "timeout":
			if !c.NextArg() {
				return nil, c.ArgErr()
			}
			dur, err := time.ParseDuration(c.Val())
			if err != nil {
				return nil, err
			}
			if dur <= 0 {
				return nil, c.Errf("timeout must be positive: %s", dur)
			}
			d.timeout = dur
		default:
			return nil, c.Errf("unknown property '%s'", c.Val())
		}
	}
	if c.Next() {
		return nil, c.Err("doh3 can only be used once per server block")
	}

	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, err
		}
		if u.Scheme != "https" || u.Hostname() == "" {
			return nil, fmt.Errorf("upstream must be an https:// URL, got %q", raw)
		}
		if u.Path == "" {
			u.Path = "/dns-query"
		}
		d.upstreams = append(d.upstreams, newUpstream(u.String(), u.Hostname(), d.bootstrap))
	}
	return d, nil
}

