# doh3

## Name

*doh3* - forwards DNS queries to upstream DNS-over-HTTPS resolvers over HTTP/3 (DoH3).

## Description

Queries are sent as RFC 8484 `POST` requests (`application/dns-message`) over QUIC. Upstreams
are tried in the order given until one answers. Connections are kept open and reused.

The TLS session secrets are written to the key log file shared with the *tls* plugin
(`SSLKEYLOGFILE`, default `/var/log/coredns/tls-keylog.txt`), so the upstream QUIC traffic can be
decrypted with Wireshark.

## Syntax

~~~
doh3 FROM URL... {
    bootstrap IP...
    timeout DURATION
}
~~~

* **FROM** is the base domain to match for the request to be forwarded.
* **URL** is an `https://` DoH endpoint. When it has no path, `/dns-query` is used.
* `bootstrap` dials these IP addresses instead of resolving the upstream host names. They are
  used for every **URL**, so list one provider per *doh3* block when setting it.
* `timeout` for each upstream query, default `5s`.

## Examples

Forward everything to Google Public DNS over DoH3, without resolving `dns.google` first:

~~~ corefile
. {
    doh3 . https://dns.google/dns-query {
        bootstrap 8.8.8.8 8.8.4.4
    }
}
~~~
