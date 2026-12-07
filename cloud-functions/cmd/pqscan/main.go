package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/fenfenxu/pq-tls-checker/cloud-functions/pkg/probe"
)

func main() {
	seedsPath := flag.String("seeds", "../public/data/seeds.json", "seeds JSON path")
	outPath := flag.String("out", "../public/data/results.json", "output results JSON path")
	concurrency := flag.Int("c", 6, "concurrency")
	hostOne := flag.String("host", "", "probe a single host instead of seeds file")
	flag.Parse()

	var hosts []string
	if *hostOne != "" {
		hosts = []string{*hostOne}
	} else {
		raw, err := os.ReadFile(*seedsPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read seeds: %v\n", err)
			os.Exit(1)
		}
		var seedDoc struct {
			Hosts []string `json:"hosts"`
		}
		if err := json.Unmarshal(raw, &seedDoc); err != nil {
			fmt.Fprintf(os.Stderr, "parse seeds: %v\n", err)
			os.Exit(1)
		}
		hosts = seedDoc.Hosts
	}

	type job struct{ host string }
	jobs := make(chan job)
	var wg sync.WaitGroup
	var mu sync.Mutex
	results := make([]probe.Result, 0, len(hosts))

	worker := func() {
		defer wg.Done()
		for j := range jobs {
			r := probe.ProbeHost(j.host)
			fmt.Fprintf(os.Stderr, "%s x25519mlkem768=%v secp256=%v tls=%s cert=%s err=%s\n",
				r.Host, r.SupportX25519MLKEM768, r.SupportSecP256r1MLKEM768, r.TLSVersion, r.CertPublicKey, r.Error)
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		}
	}

	n := *concurrency
	if n < 1 {
		n = 1
	}
	wg.Add(n)
	for i := 0; i < n; i++ {
		go worker()
	}
	for _, h := range hosts {
		jobs <- job{host: h}
	}
	close(jobs)
	wg.Wait()

	// stable order by seeds list
	byHost := map[string]probe.Result{}
	for _, r := range results {
		byHost[r.Host] = r
	}
	ordered := make([]probe.Result, 0, len(hosts))
	for _, h := range hosts {
		h = probe.NormalizeHost(h)
		if r, ok := byHost[h]; ok {
			ordered = append(ordered, r)
		}
	}

	doc := map[string]any{
		"generated_at": probe.FormatCheckedAt(time.Now()),
		"timezone":     "Asia/Shanghai",
		"method":       "go crypto/tls exclusive CurvePreferences",
		"source":       "local pqscan",
		"results":      ordered,
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, append(out, '\n'), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d results to %s\n", len(ordered), *outPath)
}
