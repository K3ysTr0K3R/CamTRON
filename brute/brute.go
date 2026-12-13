package brute

import (
	"context"
	"sync"
	"time"
)

type Result struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	Path     string `json:"path,omitempty"`
	URL      string `json:"url,omitempty"`
}

type ProgressFunc func(protocol string, completed, total int, message string)

type Config struct {
	Host         string
	ONVIFPorts   []int
	RTSPPorts    []int
	Usernames    []string
	Passwords    []string
	RTSPPaths    []string
	Threads      int
	Timeout      time.Duration
	Delay        time.Duration
	ONVIFEnabled bool
	RTSPEnabled  bool
	OnProgress   ProgressFunc
}

func Run(ctx context.Context, cfg Config) []Result {
	if cfg.Threads < 1 {
		cfg.Threads = 8
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if len(cfg.Usernames) == 0 {
		cfg.Usernames = DefaultUsernames
	}
	if len(cfg.Passwords) == 0 {
		cfg.Passwords = DefaultPasswords
	}
	if len(cfg.ONVIFPorts) == 0 {
		cfg.ONVIFPorts = DefaultONVIFPorts
	}
	if len(cfg.RTSPPorts) == 0 {
		cfg.RTSPPorts = DefaultRTSPPorts
	}
	if len(cfg.RTSPPaths) == 0 {
		cfg.RTSPPaths = DefaultRTSPPaths
	}

	var mu sync.Mutex
	var results []Result

	if cfg.ONVIFEnabled {
		if r := onvifBrute(ctx, cfg); r != nil {
			mu.Lock()
			results = append(results, *r)
			mu.Unlock()
		}
	}
	if cfg.RTSPEnabled {
		rs := rtspBrute(ctx, cfg)
		mu.Lock()
		results = append(results, rs...)
		mu.Unlock()
	}
	return results
}
