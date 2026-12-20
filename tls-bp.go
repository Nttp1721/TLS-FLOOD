package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var cloudflareCIDRs = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

func parseCloudflarePrefixes() ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(cloudflareCIDRs))
	for _, raw := range cloudflareCIDRs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}

func isAllowedRemoteAddr(addr net.Addr, allowLoopback bool, prefixes []netip.Prefix) bool {
	var host string
	switch a := addr.(type) {
	case *net.TCPAddr:
		host = a.IP.String()
	default:
		var err error
		host, _, err = net.SplitHostPort(addr.String())
		if err != nil {
			host = addr.String()
		}
	}

	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()

	if allowLoopback && ip.IsLoopback() {
		return true
	}
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func writeNftablesScript(scriptPath string, listenPort string) error {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("set -euo pipefail\n\n")
	b.WriteString("CF_CIDRS=(\n")
	for _, cidr := range cloudflareCIDRs {
		fmt.Fprintf(&b, "  %q\n", cidr)
	}
	b.WriteString(")\n\n")
	fmt.Fprintf(&b, `nft add table inet cf_bypass_guard
nft flush table inet cf_bypass_guard
nft add chain inet cf_bypass_guard input '{ type filter hook input priority 0; policy accept; }'
nft add set inet cf_bypass_guard cf_v4 '{ type ipv4_addr; flags interval; }'
nft add set inet cf_bypass_guard cf_v6 '{ type ipv6_addr; flags interval; }'

for cidr in "${CF_CIDRS[@]}"; do
  if [[ "$cidr" == *":"* ]]; then
    nft add element inet cf_bypass_guard cf_v6 "{ $cidr }"
  else
    nft add element inet cf_bypass_guard cf_v4 "{ $cidr }"
  fi
done

nft add rule inet cf_bypass_guard input iif "lo" accept
nft add rule inet cf_bypass_guard input ct state established,related accept
nft add rule inet cf_bypass_guard input tcp dport %s ip saddr @cf_v4 accept
nft add rule inet cf_bypass_guard input tcp dport %s ip6 saddr @cf_v6 accept
nft add rule inet cf_bypass_guard input tcp dport %s drop
`, listenPort, listenPort, listenPort)

	dir := filepath.Dir(scriptPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".cf-guard-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(b.String()); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0750); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, scriptPath)
}

type tlsGuardConfig struct {
	MaxConcurrentHandshakes int64
	MaxActiveConns        int64
	HandshakeTimeout      time.Duration
	AllowLoopback         bool
	CloudflarePrefixes    []netip.Prefix
	RejectedByIP          *atomic.Int64
}

type guardedTLSListener struct {
	net.Listener
	cfg           tlsGuardConfig
	activeConns   atomic.Int64
	activeHandshk atomic.Int64
}

func newGuardedTLSListener(addr string, tlsCfg *tls.Config, cfg tlsGuardConfig) (*guardedTLSListener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &guardedTLSListener{
		Listener: tls.NewListener(ln, tlsCfg),
		cfg:      cfg,
	}, nil
}

func (g *guardedTLSListener) Accept() (net.Conn, error) {
	for {
		conn, err := g.Listener.Accept()
		if err != nil {
			return nil, err
		}

		// Check source IP before allocating handshake/connection slots so non-Cloudflare bypass attempts fail fast.
		if !isAllowedRemoteAddr(conn.RemoteAddr(), g.cfg.AllowLoopback, g.cfg.CloudflarePrefixes) {
			if g.cfg.RejectedByIP != nil {
				g.cfg.RejectedByIP.Add(1)
			}
			_ = conn.Close()
			continue
		}

		if g.activeConns.Add(1) > g.cfg.MaxActiveConns {
			g.activeConns.Add(-1)
			_ = conn.Close()
			continue
		}

		if g.activeHandshk.Add(1) > g.cfg.MaxConcurrentHandshakes {
			g.activeHandshk.Add(-1)
			g.activeConns.Add(-1)
			_ = conn.Close()
			continue
		}

		tlsConn, ok := conn.(*tls.Conn)
		if !ok {
			g.activeHandshk.Add(-1)
			g.activeConns.Add(-1)
			return conn, nil
		}

		hsCtx, cancel := context.WithTimeout(context.Background(), g.cfg.HandshakeTimeout)
		err = tlsConn.HandshakeContext(hsCtx)
		cancel()
		g.activeHandshk.Add(-1)

		if err != nil {
			g.activeConns.Add(-1)
			_ = tlsConn.Close()
			continue
		}

		return &trackedConn{Conn: tlsConn, onClose: func() { g.activeConns.Add(-1) }}, nil
	}
}

type trackedConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (t *trackedConn) Close() error {
	err := t.Conn.Close()
	t.once.Do(t.onClose)
	return err
}

func generateSelfSignedCert(host string) (tls.Certificate, *x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:         true,
		BasicConstraintsValid: true,
		DNSNames:     []string{host},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	leaf, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	cert := tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  key,
		Leaf:        leaf,
	}
	return cert, pool, nil
}

type benchmarkReport struct {
	Target          string  `json:"target"`
	Workers         int     `json:"workers"`
	DurationSeconds float64 `json:"duration_seconds"`
	TotalRequests   int64   `json:"total_requests"`
	Succeeded       int64   `json:"succeeded"`
	Failed          int64   `json:"failed"`
	RejectedByIP    int64   `json:"rejected_by_ip"`
	MaxLatencyMs    float64 `json:"max_latency_ms"`
}

func runControlledClient(ctx context.Context, targetURL string, cert tls.Certificate, pool *x509.CertPool, workers int) benchmarkReport {
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		MaxIdleConns:        workers * 2,
		MaxIdleConnsPerHost: workers,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 3 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
		},
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
	}

	var total, okCount, errCount, maxNs atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				reqStart := time.Now()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
				if err != nil {
					if ctx.Err() == nil {
						total.Add(1)
						errCount.Add(1)
					}
					continue
				}

				resp, err := client.Do(req)
				elapsedNs := time.Since(reqStart).Nanoseconds()
				if ctx.Err() != nil {
					if resp != nil {
						_ = resp.Body.Close()
					}
					return
				}

				total.Add(1)
				for {
					prev := maxNs.Load()
					if elapsedNs <= prev || maxNs.CompareAndSwap(prev, elapsedNs) {
						break
					}
				}

				if err != nil || resp.StatusCode >= 400 {
					errCount.Add(1)
				} else {
					okCount.Add(1)
				}
				if resp != nil {
					_ = resp.Body.Close()
				}
			}
		}()
	}

	wg.Wait()
	tr.CloseIdleConnections()

	return benchmarkReport{
		Target:          targetURL,
		Workers:         workers,
		DurationSeconds: time.Since(start).Seconds(),
		TotalRequests:   total.Load(),
		Succeeded:       okCount.Load(),
		Failed:          errCount.Load(),
		MaxLatencyMs:    float64(maxNs.Load()) / 1e6,
	}
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8443", "TLS server listen address")
	workers := flag.Int("workers", 32, "Concurrent client workers")
	duration := flag.Duration("duration", 5*time.Second, "Benchmark run duration")
	maxHandshakes := flag.Int64("max-handshakes", 64, "Max concurrent TLS handshakes on server")
	maxConns := flag.Int64("max-conns", 256, "Max concurrent established connections on server")
	allowLoopback := flag.Bool("allow-loopback", true, "Allow loopback (127.0.0.1 / ::1) for local tests")
	clientCAFile := flag.String("client-ca", "", "Path to Cloudflare Authenticated Origin Pull CA PEM (optional; defaults to test cert pool)")
	nftOut := flag.String("write-nft", "", "Optional path to write nftables Cloudflare guard script")
	flag.Parse()

	if *workers < 1 || *maxHandshakes < 1 || *maxConns < 1 {
		fmt.Fprintln(os.Stderr, "workers, max-handshakes, and max-conns must be >= 1")
		os.Exit(1)
	}

	prefixes, err := parseCloudflarePrefixes()
	if err != nil {
		fmt.Fprintf(os.Stderr, "CIDR parse error: %v\n", err)
		os.Exit(1)
	}

	if *nftOut != "" {
		_, port, err := net.SplitHostPort(*listenAddr)
		if err != nil || port == "" {
			fmt.Fprintf(os.Stderr, "invalid listen address %q: %v\n", *listenAddr, err)
			os.Exit(1)
		}
		if err := writeNftablesScript(*nftOut, port); err != nil {
			fmt.Fprintf(os.Stderr, "failed writing nftables script: %v\n", err)
			os.Exit(1)
		}
	}

	cert, pool, err := generateSelfSignedCert("localhost")
	if err != nil {
		fmt.Fprintf(os.Stderr, "cert generation failed: %v\n", err)
		os.Exit(1)
	}

	clientPool := pool
	if *clientCAFile != "" {
		pemBytes, err := os.ReadFile(*clientCAFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read client CA failed: %v\n", err)
			os.Exit(1)
		}
		customPool := x509.NewCertPool()
		if !customPool.AppendCertsFromPEM(pemBytes) {
			fmt.Fprintln(os.Stderr, "failed parsing client CA PEM")
			os.Exit(1)
		}
		clientPool = customPool
	}

	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
	}

	var rejectedByIP atomic.Int64
	ln, err := newGuardedTLSListener(*listenAddr, serverTLS, tlsGuardConfig{
		MaxConcurrentHandshakes: *maxHandshakes,
		MaxActiveConns:        *maxConns,
		HandshakeTimeout:      3 * time.Second,
		AllowLoopback:         *allowLoopback,
		CloudflarePrefixes:    prefixes,
		RejectedByIP:          &rejectedByIP,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "listener error: %v\n", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "server error: %v\n", serveErr)
		}
	}()

	runCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	benchCtx, cancelBench := context.WithTimeout(runCtx, *duration)
	defer cancelBench()

	targetURL := fmt.Sprintf("https://%s/healthz", *listenAddr)
	report := runControlledClient(benchCtx, targetURL, cert, pool, *workers)
	report.RejectedByIP = rejectedByIP.Load()

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	_ = srv.Shutdown(shutdownCtx)

	out, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(out))
}
