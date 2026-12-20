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
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type tlsGuardConfig struct {
	MaxConcurrentHandshakes int64
	MaxActiveConns        int64
	HandshakeTimeout      time.Duration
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
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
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
	MaxLatencyMs    float64 `json:"max_latency_ms"`
}

func runControlledClient(ctx context.Context, targetURL string, pool *x509.CertPool, workers int) benchmarkReport {
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		MaxIdleConns:        workers * 2,
		MaxIdleConnsPerHost: workers,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 3 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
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
	flag.Parse()

	if *workers < 1 || *maxHandshakes < 1 || *maxConns < 1 {
		fmt.Fprintln(os.Stderr, "workers, max-handshakes, and max-conns must be >= 1")
		os.Exit(1)
	}

	cert, pool, err := generateSelfSignedCert("localhost")
	if err != nil {
		fmt.Fprintf(os.Stderr, "cert generation failed: %v\n", err)
		os.Exit(1)
	}

	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}

	ln, err := newGuardedTLSListener(*listenAddr, serverTLS, tlsGuardConfig{
		MaxConcurrentHandshakes: *maxHandshakes,
		MaxActiveConns:        *maxConns,
		HandshakeTimeout:      3 * time.Second,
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
	report := runControlledClient(benchCtx, targetURL, pool, *workers)

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()
	_ = srv.Shutdown(shutdownCtx)

	out, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println(string(out))
}
