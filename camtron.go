package main

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/bubbles/progress"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/net/html"
	"gopkg.in/yaml.v3"

	"github.com/K3ysTr0K3R/CamTRON/brute"
	"github.com/K3ysTr0K3R/CamTRON/modules"
)

const maxBodySize = 2 << 20

var (
	cyan   = lipgloss.NewStyle().Foreground(lipgloss.Color("6"))
	green  = lipgloss.NewStyle().Foreground(lipgloss.Color("2"))
	yellow = lipgloss.NewStyle().Foreground(lipgloss.Color("3"))
	purple = lipgloss.NewStyle().Foreground(lipgloss.Color("5"))
	red    = lipgloss.NewStyle().Foreground(lipgloss.Color("1"))
	gray   = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	faint  = lipgloss.NewStyle().Faint(true)
	border = lipgloss.NewStyle().
		BorderStyle(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("6")).
		Padding(0, 2)

	stderrMu    sync.Mutex
	bruteActive atomic.Bool
)

type Rule struct {
	Brand         string `yaml:"brand"`
	Path          string `yaml:"path"`
	Condition     string `yaml:"condition"`
	Exclude       string `yaml:"exclude"`
	CaseSensitive bool   `yaml:"case_sensitive"`
}

var defaultRules = []Rule{
	{"avtech", "/", "title=`::: Login :::`", "", false},
	{"avtech", "/", "title=`Remote Surveillance`&&title=`Any time & Any where`", "", false},
	{"avtech", "/nobody/favicon.ico", "md5=`6a7e13b3f9197a383c96618fe32e345a`", "", true},
	{"axis", "/favicon.ico", "md5=`a3fd8705f010b90e37d42128000f620b`", "", true},
	{"cctv", "/", "body=`IP Surveillance for Your Life`", "", false},
	{"cctv", "/", "body=`/nobody/loginDevice.js`", "", false},
	{"cctv", "/", "headers=`JAWS`", "", false},
	{"dahua", "/", "body=`WEB SERVICE`", "", false},
	{"dahua", "/", "title=`WEB SERVICE`", "", false},
	{"cctv", "/favicon.ico", "md5=`f066b751b858f75ef46536f5b357972b`", "", true},
	{"dahua", "/favicon.ico", "md5=`bd9e17c46bbbc18af2a2bd718dddad0e`", "", true},
	{"dahua", "/favicon.ico", "md5=`605f51b413980667766a9aff2e53b9ed`", "", true},
	{"dahua", "/favicon.ico", "md5=`b39f249362a2e4ab62be4ddbc9125f53`", "", true},
	{"dahua", "/image/lgbg.jpg", "md5=`4ff53be6165e430af41d782e00207fda`", "", true},
	{"dlink-dcs", "/", "headers=`realm=\"DCS`", "", false},
	{"dlink-dcs", "/", "headers=`realm=DCS`", "", false},
	{"dvr", "/login.rsp", "title=`LOGIN`", "", false},
	{"geovision", "/", "title=`GeoVision`", "", false},
	{"hikvision", "/", "body=`doc/page/login.asp`", "", false},
	{"hikvision", "/", "body=`g_szCacheTime`&&body=`iVMS`", "", false},
	{"hikvision", "/", "headers=`Webs`", "", false},
	{"hikvision", "/", "headers=`APP-webs`", "", false},
	{"hikvision", "/", "headers=`DVRDVS-Webs`", "", false},
	{"hikvision", "/", "headers=`DNVRS-Webs`", "", false},
	{"hikvision", "/", "headers=`Hikvision-Webs`", "", false},
	{"hikvision", "/", "headers=`_goaheadwebSessionId`", "", false},
	{"hikvision", "/", "title=`hikvision`", "", false},
	{"hikvision", "/favicon.ico", "md5=`89b932fcc47cf4ca3faadb0cfdef89cf`", "", true},
	{"instar", "/", "title=`INSTAR`&&title=`Camera`", "", false},
	{"ipcamera", "/", "headers=`IPCamera`&&status_code=`401`", "", false},
	{"netwave", "/", "headers=`Netwave IP Camera`", "", false},
	{"nuuo", "/", "title=`network video recorder login`", "", false},
	{"reecam", "/", "headers=`ReeCam IP Camera`", "", false},
	{"tenda", "/", "title=`Tenda | login`", "", false},
	{"tenda", "/", "title=`Tenda|login`", "", false},
	{"tenda", "/", "title=`Tenda | 登录`", "", false},
	{"tenda", "/", "title=`Tenda|登录`", "", false},
	{"tenda", "/", "title=`Tenda | Web Master`", "", false},
	{"tenda", "/", "title=`Tenda | Wireless Router`", "", false},
	{"tenda", "/favicon.ico", "md5=`fa31b29eab2da688b11d8fafc5fc6b27`", "", true},
	{"uniview", "/favicon.ico", "md5=`1536f25632f78fb03babedcb156d3f69`", "", true},
	{"uniview", "/skin/default_1/images/logo.png", "md5=`c30a692ad0d1324389485de06c96d9b8`", "", true},
	{"xiongmai", "/", "title=`NETSurveillance WEB`", "", false},
	{"xiongmai", "/", "title=`NetSurveillance WEB`", "", false},
}

type scanResult struct {
	host   string
	brands []string
	cves   []modules.Match
	brute  []brute.Result
}

type pathCache struct {
	mu    sync.Mutex
	items map[string]*pathEntry
}

type pathEntry struct {
	resp *http.Response
	body []byte
	ok   bool
	once sync.Once
}

func newPathCache() *pathCache {
	return &pathCache{items: make(map[string]*pathEntry)}
}

func (pc *pathCache) get(client *http.Client, url string, maxRetries int) (*http.Response, []byte, bool) {
	pc.mu.Lock()
	entry, exists := pc.items[url]
	if !exists {
		entry = &pathEntry{}
		pc.items[url] = entry
	}
	pc.mu.Unlock()

	entry.once.Do(func() {
		resp, body, err := fetchWithRetry(client, url, maxRetries)
		entry.resp = resp
		entry.body = body
		entry.ok = err == nil
	})

	return entry.resp, entry.body, entry.ok
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
			MaxIdleConns:          200,
			MaxIdleConnsPerHost:   50,
			MaxConnsPerHost:       50,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   2 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			DisableCompression:    true,
			ForceAttemptHTTP2:     false,
			DialContext: (&net.Dialer{
				Timeout:   2 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func fetchRaw(client *http.Client, url string) (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	resp.Body.Close()

	return resp, body, nil
}

func fetchWithRetry(client *http.Client, url string, maxRetries int) (*http.Response, []byte, error) {
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		resp, body, err := fetchRaw(client, url)
		if err == nil {
			return resp, body, nil
		}
		lastErr = err
		if attempt < maxRetries {
			time.Sleep(time.Duration(1<<uint(attempt)) * 100 * time.Millisecond)
		}
	}
	return nil, nil, lastErr
}

func scanPortsFast(host string, ports []int, timeout time.Duration, concurrency int) []int {
	if len(ports) == 0 {
		return nil
	}
	if concurrency <= 0 {
		concurrency = 200
	}
	if concurrency > len(ports) {
		concurrency = len(ports)
	}

	jobs := make(chan int, concurrency*2)
	var open []int
	var mu sync.Mutex
	var wg sync.WaitGroup

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
				if err != nil {
					continue
				}
				conn.Close()
				mu.Lock()
				open = append(open, port)
				mu.Unlock()
			}
		}()
	}

	for _, p := range ports {
		jobs <- p
	}
	close(jobs)
	wg.Wait()

	sort.Ints(open)
	return open
}

func isAlive(client *http.Client, url string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "HEAD", url, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return true
}

func buildRuleURL(base, path string) string {
	if path == "" || path == "/" {
		return strings.TrimRight(base, "/")
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
}

func expandCIDR(targets []string) []string {
	var out []string
	for _, t := range targets {
		if !strings.Contains(t, "/") {
			out = append(out, t)
			continue
		}
		if hosts := cidrToHosts(t); hosts != nil {
			out = append(out, hosts...)
			continue
		}
		// Not valid CIDR notation (e.g. a URL like "http://host/path" or a
		// host with a path component) — keep the target as-is instead of
		// silently dropping it.
		out = append(out, t)
	}
	return out
}

func cidrToHosts(cidr string) []string {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil
	}
	ones, bits := ipnet.Mask.Size()
	var all []string
	for ip := ipnet.IP.Mask(ipnet.Mask); ipnet.Contains(ip); incIP(ip) {
		all = append(all, ip.String())
	}
	if (bits-ones) > 1 && len(all) > 2 {
		return all[1 : len(all)-1]
	}
	return all
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func scanTarget(client *http.Client, target string, ports []int, maxRetries int, vuln bool, bruteCfg *brute.Config) scanResult {
	scanPorts := ports
	if bruteCfg != nil {
		portSet := make(map[int]bool, len(ports))
		for _, p := range ports {
			portSet[p] = true
		}
		if bruteCfg.ONVIFEnabled {
			src := bruteCfg.ONVIFPorts
			if len(src) == 0 {
				src = brute.DefaultONVIFPorts
			}
			for _, p := range src {
				portSet[p] = true
			}
		}
		if bruteCfg.RTSPEnabled {
			src := bruteCfg.RTSPPorts
			if len(src) == 0 {
				src = brute.DefaultRTSPPorts
			}
			for _, p := range src {
				portSet[p] = true
			}
		}
		scanPorts = make([]int, 0, len(portSet))
		for p := range portSet {
			scanPorts = append(scanPorts, p)
		}
		sort.Ints(scanPorts)
	}

	statusPortScan(target, scanPorts)
	openPorts := scanPortsFast(target, scanPorts, 500*time.Millisecond, 200)
	if len(openPorts) == 0 {
		return scanResult{}
	}

	stderrMu.Lock()
	fmt.Fprintf(os.Stderr, "\r\033[K  %s %s open ports: %v\n",
		cyan.Render("→"), yellow.Render(target), openPorts)
	stderrMu.Unlock()

	var foundHost string
	var foundBrands []string
	var foundResp *http.Response
	var foundBody []byte
	var foundURL string

	for _, port := range openPorts {
		url := fmt.Sprintf("http://%s:%d", target, port)
		if !isAlive(client, url) {
			continue
		}
		brands, rootResp, rootBody := matchRulesWithRoot(client, url, maxRetries)
		if len(brands) > 0 {
			foundHost = fmt.Sprintf("%s:%d", target, port)
			foundBrands = brands
			foundResp = rootResp
			foundBody = rootBody
			foundURL = url
			break
		}
	}

	result := scanResult{}
	if foundHost != "" {
		result.host = foundHost
		result.brands = foundBrands
		if vuln {
			result.cves = runVulnModules(client, foundURL, foundBrands, foundResp, foundBody)
		}
	}

	if bruteCfg != nil {
		cfg := *bruteCfg
		cfg.Host = target

		openSet := make(map[int]bool, len(openPorts))
		for _, p := range openPorts {
			openSet[p] = true
		}

		var onvifPorts []int
		sourceONVIF := cfg.ONVIFPorts
		if len(sourceONVIF) == 0 {
			sourceONVIF = brute.DefaultONVIFPorts
		}
		for _, p := range sourceONVIF {
			if openSet[p] {
				onvifPorts = append(onvifPorts, p)
			}
		}
		if len(onvifPorts) > 0 {
			cfg.ONVIFPorts = onvifPorts
		} else {
			cfg.ONVIFEnabled = false
		}

		var rtspPorts []int
		sourceRTSP := cfg.RTSPPorts
		if len(sourceRTSP) == 0 {
			sourceRTSP = brute.DefaultRTSPPorts
		}
		for _, p := range sourceRTSP {
			if openSet[p] {
				rtspPorts = append(rtspPorts, p)
			}
		}
		if len(rtspPorts) > 0 {
			cfg.RTSPPorts = rtspPorts
		} else {
			cfg.RTSPEnabled = false
		}

		if cfg.ONVIFEnabled || cfg.RTSPEnabled {
			cfg.OnProgress = func(protocol string, completed, total int, msg string) {
				if total <= 0 {
					return
				}
				bruteActive.Store(true)
				pct := float64(completed) / float64(total)
				if pct > 1 {
					pct = 1
				}
				barWidth := 40
				filled := int(pct * float64(barWidth))
				bar := strings.Repeat("█", filled) + strings.Repeat("░", barWidth-filled)
				stderrMu.Lock()
				fmt.Fprintf(os.Stderr, "\r\033[K  %s %s %s %s %s",
					cyan.Render("→"),
					purple.Render(protocol),
					green.Render(bar),
					faint.Render(fmt.Sprintf("%d/%d", completed, total)),
					faint.Render(msg))
				stderrMu.Unlock()
			}
			result.brute = brute.Run(context.Background(), cfg)
			bruteActive.Store(false)
			stderrMu.Lock()
			fmt.Fprint(os.Stderr, "\r\033[K")
			stderrMu.Unlock()
			if result.host == "" && len(result.brute) > 0 {
				result.host = fmt.Sprintf("%s:%d", target, result.brute[0].Port)
			}
		}
	}

	return result
}

func runVulnModules(client *http.Client, baseURL string, brands []string,
	rootResp *http.Response, rootBody []byte) []modules.Match {
	ctx := &modules.ScanContext{
		BaseURL:  baseURL,
		Brands:   brands,
		Client:   client,
		RootResp: rootResp,
		RootBody: rootBody,
	}
	var matches []modules.Match
	for _, m := range modules.ForBrands(brands) {
		if hit := m.Detect(ctx); hit != nil {
			matches = append(matches, *hit)
		}
	}
	return matches
}

func matchRules(client *http.Client, baseURL string, maxRetries int) []string {
	brands, _, _ := matchRulesWithRoot(client, baseURL, maxRetries)
	return brands
}

func matchRulesWithRoot(client *http.Client, baseURL string, maxRetries int) ([]string, *http.Response, []byte) {
	cache := newPathCache()
	var detected []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)

	for _, r := range rules {
		wg.Add(1)
		go func(r Rule) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			fullURL := buildRuleURL(baseURL, r.Path)
			resp, body, ok := cache.get(client, fullURL, maxRetries)
			if !ok {
				return
			}
			if !evaluateCondition(resp, body, r) {
				return
			}
			mu.Lock()
			if !slices.Contains(detected, r.Brand) {
				detected = append(detected, r.Brand)
			}
			mu.Unlock()
		}(r)
	}
	wg.Wait()

	rootURL := buildRuleURL(baseURL, "/")
	rootResp, rootBody, _ := cache.get(client, rootURL, maxRetries)
	return detected, rootResp, rootBody
}

func evaluateCondition(resp *http.Response, body []byte, rule Rule) bool {
	if rule.Exclude != "" && bodyContains(body, rule.Exclude, rule.CaseSensitive) {
		return false
	}
	for _, cond := range strings.Split(rule.Condition, "&&") {
		if !checkCondition(resp, body, cond, rule.CaseSensitive) {
			return false
		}
	}
	return true
}

func checkCondition(resp *http.Response, body []byte, cond string, caseSensitive bool) bool {
	parts := strings.SplitN(cond, "=", 2)
	if len(parts) != 2 {
		return false
	}
	key := strings.TrimSpace(parts[0])
	val := normalize(strings.Trim(parts[1], "` "), caseSensitive)

	switch key {
	case "title":
		return strings.Contains(normalize(extractTitle(body), caseSensitive), val)
	case "body":
		return strings.Contains(normalize(string(body), caseSensitive), val)
	case "headers":
		return matchHeaders(resp, val, caseSensitive)
	case "md5":
		return fmt.Sprintf("%x", md5.Sum(body)) == val
	case "status_code":
		return fmt.Sprintf("%d", resp.StatusCode) == val
	default:
		return false
	}
}

func bodyContains(body []byte, substr string, caseSensitive bool) bool {
	return strings.Contains(normalize(string(body), caseSensitive), normalize(substr, caseSensitive))
}

func matchHeaders(resp *http.Response, value string, caseSensitive bool) bool {
	for name, vals := range resp.Header {
		if strings.Contains(normalize(name, caseSensitive), value) {
			return true
		}
		for _, v := range vals {
			if strings.Contains(normalize(v, caseSensitive), value) {
				return true
			}
		}
	}
	return false
}

func normalize(s string, caseSensitive bool) string {
	if caseSensitive {
		return s
	}
	return strings.ToLower(s)
}

func extractTitle(body []byte) string {
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return ""
	}
	return findTitle(doc)
}

func findTitle(n *html.Node) string {
	if n.Type == html.ElementNode && n.Data == "title" && n.FirstChild != nil {
		return n.FirstChild.Data
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if t := findTitle(c); t != "" {
			return t
		}
	}
	return ""
}

func loadTargetsFromFile(path string) ([]string, error) {
	var f io.Reader
	if path == "-" {
		f = os.Stdin
	} else {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		f = file
	}
	var targets []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		if line := strings.TrimSpace(s.Text()); line != "" {
			targets = append(targets, line)
		}
	}
	return targets, s.Err()
}

func loadRules(path string) ([]Rule, error) {
	if path == "" {
		return defaultRules, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Rules []Rule `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return cfg.Rules, nil
}

func parsePorts(portStr string) []int {
	if portStr == "" {
		return []int{80}
	}
	var ports []int
	seen := map[int]bool{}
	for _, part := range strings.Split(portStr, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				continue
			}
			for p := start; p <= end; p++ {
				if !seen[p] {
					seen[p] = true
					ports = append(ports, p)
				}
			}
		} else {
			if p, err := strconv.Atoi(part); err == nil && p > 0 && p < 65536 {
				if !seen[p] {
					seen[p] = true
					ports = append(ports, p)
				}
			}
		}
	}
	if len(ports) == 0 {
		return []int{80}
	}
	return ports
}

func loadLinesFromFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		if line := strings.TrimSpace(s.Text()); line != "" {
			lines = append(lines, line)
		}
	}
	return lines, s.Err()
}

func buildBruteConfig(host string, users, passes []string, onvifOnly, rtspOnly bool,
	threads int, timeout, delay time.Duration,
	onvifPorts, rtspPorts []int) *brute.Config {
	cfg := &brute.Config{
		Host:         host,
		Usernames:    users,
		Passwords:    passes,
		Threads:      threads,
		Timeout:      timeout,
		Delay:        delay,
		ONVIFEnabled: !rtspOnly,
		RTSPEnabled:  !onvifOnly,
	}
	if len(onvifPorts) > 0 {
		cfg.ONVIFPorts = onvifPorts
	}
	if len(rtspPorts) > 0 {
		cfg.RTSPPorts = rtspPorts
	}
	return cfg
}

type Result struct {
	Target string         `json:"target"`
	Brands []string       `json:"brands"`
	CVEs   []modules.Match `json:"cves,omitempty"`
	Brute  []brute.Result `json:"brute,omitempty"`
}

type OutputWriter interface {
	Write(result Result) error
	Flush()
}

type CSVWriter struct {
	w *csv.Writer
}

func NewCSVWriter(w io.Writer) *CSVWriter {
	cw := csv.NewWriter(w)
	cw.Write([]string{"Target", "Brands", "CVEs", "Brute"})
	cw.Flush()
	return &CSVWriter{w: cw}
}

func (c *CSVWriter) Write(result Result) error {
	cves := make([]string, 0, len(result.CVEs))
	for _, m := range result.CVEs {
		cves = append(cves, m.CVE)
	}
	bruteStrs := make([]string, 0, len(result.Brute))
	for _, b := range result.Brute {
		s := fmt.Sprintf("%s:%s:%s@%d", b.Protocol, b.Username, b.Password, b.Port)
		if b.Path != "" {
			s += b.Path
		}
		bruteStrs = append(bruteStrs, s)
	}
	return c.w.Write([]string{
		result.Target,
		strings.Join(result.Brands, ", "),
		strings.Join(cves, ", "),
		strings.Join(bruteStrs, ";"),
	})
}

func (c *CSVWriter) Flush() { c.w.Flush() }

type JSONWriter struct {
	enc *json.Encoder
}

func NewJSONWriter(w io.Writer) *JSONWriter {
	return &JSONWriter{enc: json.NewEncoder(w)}
}

func (j *JSONWriter) Write(result Result) error { return j.enc.Encode(result) }
func (j *JSONWriter) Flush()                    {}

func formatHostWithColors(host string) string {
	lastColon := strings.LastIndex(host, ":")
	if lastColon == -1 {
		return yellow.Render(host)
	}
	return yellow.Render(host[:lastColon]) + green.Render(":") + cyan.Render(host[lastColon+1:])
}

func parseTargets(urlFlag, ipFlag, fileFlag string) ([]string, error) {
	var targets []string
	if urlFlag != "" {
		targets = append(targets, urlFlag)
	}
	if ipFlag != "" {
		targets = append(targets, ipFlag)
	}
	if fileFlag != "" {
		loaded, err := loadTargetsFromFile(fileFlag)
		if err != nil {
			return nil, err
		}
		targets = append(targets, loaded...)
	}
	return expandCIDR(targets), nil
}

func startProgressTicker(bar progress.Model, total int, processed, found *atomic.Int64) chan struct{} {
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
		i := 0
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if bruteActive.Load() {
					continue
				}
				p := processed.Load()
				f := found.Load()
				pct := float64(p) / float64(total)
				spin := frames[i%len(frames)]
				i++
				stderrMu.Lock()
				fmt.Fprintf(os.Stderr, "\r\033[K  %s %s %s",
					cyan.Render(spin),
					bar.ViewAs(pct),
					faint.Render(fmt.Sprintf("%d/%d | found: %d", p, total, f)))
				stderrMu.Unlock()
			}
		}
	}()
	return done
}

func runWorkers(client *http.Client, targets []string, threads int, ports []int,
	maxRetries int, vuln bool, bruteCfg *brute.Config,
	writer OutputWriter, processed, found *atomic.Int64) {

	jobs := make(chan string, threads*2)
	var mu sync.Mutex
	var wg sync.WaitGroup

	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				handleTarget(client, target, ports, maxRetries, vuln, bruteCfg, writer, &mu, found)
				processed.Add(1)
			}
		}()
	}

	for _, t := range targets {
		jobs <- t
	}
	close(jobs)
	wg.Wait()
}

func statusPortScan(target string, ports []int) {
	portStr := ""
	if len(ports) <= 20 {
		parts := make([]string, len(ports))
		for i, p := range ports {
			parts[i] = strconv.Itoa(p)
		}
		portStr = "[" + strings.Join(parts, ",") + "]"
	} else {
		portStr = fmt.Sprintf("(%d ports)", len(ports))
	}
	stderrMu.Lock()
	fmt.Fprintf(os.Stderr, "\r\033[K  %s port scanning %s %s\n",
		cyan.Render("→"),
		yellow.Render(target),
		portStr)
	stderrMu.Unlock()
}

func handleTarget(client *http.Client, target string, ports []int, maxRetries int,
	vuln bool, bruteCfg *brute.Config, writer OutputWriter,
	mu *sync.Mutex, found *atomic.Int64) {

	result := scanTarget(client, target, ports, maxRetries, vuln, bruteCfg)
	if result.host == "" {
		return
	}
	found.Add(1)

	mu.Lock()
	defer mu.Unlock()

	stderrMu.Lock()
	fmt.Fprint(os.Stderr, "\r\033[K")
	stderrMu.Unlock()

	fmt.Fprintf(os.Stdout, "%s %s %s\n",
		green.Render("[+]"),
		formatHostWithColors(result.host),
		purple.Render(strings.Join(result.brands, ", ")))

	for _, m := range result.cves {
		fmt.Fprintf(os.Stdout, "    %s %s %s\n",
			red.Render("[CVE]"),
			red.Render(m.CVE),
			faint.Render(fmt.Sprintf("(%s, %s) — %s", m.Severity, m.Confidence, m.Evidence)))
	}

	for _, b := range result.brute {
		loc := fmt.Sprintf("%s:%d", b.Host, b.Port)
		if b.Path != "" {
			loc += b.Path
		}
		fmt.Fprintf(os.Stdout, "    %s %s %s %s\n",
			cyan.Render("[BRUTE]"),
			purple.Render(b.Protocol),
			green.Render(b.Username+":"+b.Password),
			faint.Render("@"+loc))
	}

	if writer != nil {
		writer.Write(Result{
			Target: result.host,
			Brands: result.brands,
			CVEs:   result.cves,
			Brute:  result.brute,
		})
		writer.Flush()
	}
}

var rules []Rule

func printBanner() {
	content := green.Render("CamTRON - Camera Scanner") + "\n" +
		gray.Render("Automated Detection of Surveillance Devices") + "\n" +
		green.Render("Coded By - K3ysTr0K3R")
	fmt.Fprintln(os.Stderr, border.Render(content))
	fmt.Fprintln(os.Stderr)
}

func main() {
	log.SetOutput(io.Discard)
	printBanner()

	urlFlag := flag.String("u", "", "Scan a single URL")
	ipFlag := flag.String("ip", "", "Scan a single IP/CIDR")
	fileFlag := flag.String("f", "", "File with targets (one per line, use '-' for stdin)")
	threads := flag.Int("t", 50, "Number of concurrent workers")
	outputFlag := flag.String("o", "", "Output file (CSV or JSON, depending on -json)")
	appendFlag := flag.Bool("append", false, "Append to output file instead of overwrite")
	rulesFlag := flag.String("rules", "", "Path to YAML rules file (optional)")
	portsFlag := flag.String("p", "80", "Ports to scan (e.g. 80,443,1-1000,8000-9000)")
	retriesFlag := flag.Int("retries", 3, "Number of retries for HTTP requests")
	jsonFlag := flag.Bool("json", false, "Output in JSONL format instead of CSV")
	vulnFlag := flag.Bool("vuln", false, "Enable CVE vulnerability detection")

	bruteFlag := flag.Bool("brute", false, "Enable ONVIF/RTSP brute-force after fingerprinting")
	bruteONVIF := flag.Bool("brute-onvif", false, "ONVIF brute-force only")
	bruteRTSP := flag.Bool("brute-rtsp", false, "RTSP brute-force only")
	bruteUser := flag.String("brute-user", "", "Comma-separated usernames")
	brutePass := flag.String("brute-pass", "", "Comma-separated passwords")
	bruteUserFile := flag.String("brute-userfile", "", "File with usernames (one per line)")
	brutePassFile := flag.String("brute-passfile", "", "File with passwords (one per line)")
	bruteThreads := flag.Int("brute-threads", 8, "Brute-force threads per target")
	bruteDelay := flag.Duration("brute-delay", 0, "Delay between brute-force attempts")
	bruteTimeout := flag.Duration("brute-timeout", 5*time.Second, "Per-attempt brute-force timeout")
	bruteONVIFPorts := flag.String("brute-onvif-ports", "", "Comma-separated ONVIF ports (default: built-in)")
	bruteRTSPPorts := flag.String("brute-rtsp-ports", "", "Comma-separated RTSP ports (default: built-in)")

	flag.Parse()

	var err error
	rules, err = loadRules(*rulesFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, red.Render(fmt.Sprintf("Error loading rules: %v", err)))
		return
	}

	ports := parsePorts(*portsFlag)
	targets, err := parseTargets(*urlFlag, *ipFlag, *fileFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, red.Render(fmt.Sprintf("Error: %v", err)))
		return
	}
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, red.Render("Please specify -u, -ip, or -f"))
		flag.Usage()
		return
	}

	var bruteCfg *brute.Config
	if *bruteFlag || *bruteONVIF || *bruteRTSP {
		var users, passes []string
		if *bruteUser != "" {
			users = strings.Split(*bruteUser, ",")
		} else if *bruteUserFile != "" {
			users, err = loadLinesFromFile(*bruteUserFile)
			if err != nil {
				fmt.Fprintln(os.Stderr, red.Render(fmt.Sprintf("Error loading user file: %v", err)))
				return
			}
		}
		if *brutePass != "" {
			passes = strings.Split(*brutePass, ",")
		} else if *brutePassFile != "" {
			passes, err = loadLinesFromFile(*brutePassFile)
			if err != nil {
				fmt.Fprintln(os.Stderr, red.Render(fmt.Sprintf("Error loading pass file: %v", err)))
				return
			}
		}
		onvifPorts := parsePorts(*bruteONVIFPorts)
		rtspPorts := parsePorts(*bruteRTSPPorts)
		if *bruteONVIFPorts == "" {
			onvifPorts = nil
		}
		if *bruteRTSPPorts == "" {
			rtspPorts = nil
		}
		bruteCfg = buildBruteConfig("", users, passes,
			*bruteONVIF && !*bruteRTSP,
			*bruteRTSP && !*bruteONVIF,
			*bruteThreads, *bruteTimeout, *bruteDelay,
			onvifPorts, rtspPorts)
	}

	total := len(targets)
	fmt.Fprintln(os.Stderr, cyan.Render(fmt.Sprintf(
		"Loaded %d targets, scanning ports %v with %d workers", total, ports, *threads)))
	if *vulnFlag {
		fmt.Fprintln(os.Stderr, cyan.Render(fmt.Sprintf(
			"CVE detection enabled — %d module(s) registered", len(modules.All()))))
	}
	if bruteCfg != nil {
		fmt.Fprintln(os.Stderr, cyan.Render(fmt.Sprintf(
			"Brute-force enabled — ONVIF=%v RTSP=%v threads=%d",
			bruteCfg.ONVIFEnabled, bruteCfg.RTSPEnabled, bruteCfg.Threads)))
	}

	var writer OutputWriter
	if *outputFlag != "" {
		var f *os.File
		if *appendFlag {
			f, err = os.OpenFile(*outputFlag, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		} else {
			f, err = os.Create(*outputFlag)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, red.Render(fmt.Sprintf("Error opening output: %v", err)))
			return
		}
		defer f.Close()
		if *jsonFlag {
			writer = NewJSONWriter(f)
		} else {
			writer = NewCSVWriter(f)
		}
	}

	client := newHTTPClient()
	bar := progress.New(progress.WithScaledGradient("#6C8EBF", "#82AAFF"), progress.WithWidth(40))

	var processed, found atomic.Int64
	startTime := time.Now()

	done := startProgressTicker(bar, total, &processed, &found)
	runWorkers(client, targets, *threads, ports, *retriesFlag, *vulnFlag, bruteCfg, writer, &processed, &found)
	close(done)

	stderrMu.Lock()
	fmt.Fprintf(os.Stderr, "\r\033[K  %s %s\n",
		bar.ViewAs(1.0),
		faint.Render(fmt.Sprintf("%d/%d | found: %d", total, total, found.Load())))
	stderrMu.Unlock()

	elapsed := time.Since(startTime)
	if *outputFlag != "" {
		fmt.Fprintln(os.Stderr, cyan.Render(fmt.Sprintf("Results saved to %s", *outputFlag)))
	}
	fmt.Fprintln(os.Stderr, cyan.Render(fmt.Sprintf(
		"Scan completed: %d devices from %d targets in %.2fs (%.1f/s)",
		found.Load(), total, elapsed.Seconds(), float64(total)/elapsed.Seconds())))
}
