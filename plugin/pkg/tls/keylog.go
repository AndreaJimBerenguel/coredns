package tls

import (
	"io"
	"log"
	"os"
	"sync"
)

// DefaultKeyLogPath is used when SSLKEYLOGFILE is not set.
const DefaultKeyLogPath = "/var/log/coredns/tls-keylog.txt"

var (
	keyLogOnce   sync.Once
	keyLogWriter io.Writer
)

// KeyLogWriter returns the writer shared by every TLS/QUIC connection (server and
// client side) to log session secrets in NSS key log format, so captured traffic
// can be decrypted with Wireshark. The file is opened in append mode, which lets
// it be truncated externally while CoreDNS runs. Returns nil if it can't be opened.
func KeyLogWriter() io.Writer {
	keyLogOnce.Do(func() {
		path := os.Getenv("SSLKEYLOGFILE")
		if path == "" {
			path = DefaultKeyLogPath
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
		if err != nil {
			log.Printf("[tls] Failed to open keylog file: %v", err)
			return
		}
		log.Printf("[tls] TLS key logging enabled: %s", path)
		keyLogWriter = f
	})
	return keyLogWriter
}
