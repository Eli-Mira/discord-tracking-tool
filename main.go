// recon — recursive Discord-centric OSINT pivoter (improved).
// Seed it with a Discord ID, username, email, phone, domain or Steam vanity,
// and it walks the pivot graph breadth-first, recording every edge.
//
// Improvements over the original:
//   - Body-match verification for platform enumeration (fewer false positives)
//   - Multiple output formats: json, csv, html, md
//   - Config file (--config) for API keys and settings
//   - Safety limits: --max-nodes, --max-duration
//   - Static, vendored build (CGO_ENABLED=0, go mod vendor) for independence
package main

import (
	"bufio"
	"context"
	"crypto/md5"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nyaruka/phonenumbers"
	"golang.org/x/time/rate"
)

//go:embed platforms.json
var platformFS embed.FS

const version = "2.0.0"

// ----------------------------------------------------------------- config

type Config struct {
	DiscordBotToken string `json:"discord_bot_token"`
	CordcatAPIKey   string `json:"cordcat_api_key"`
	HIBPAPIKey      string `json:"hibp_api_key"`
	GitHubToken     string `json:"github_token"`
	Workers         int    `json:"workers"`
	Depth           int    `json:"depth"`
	Timeout         string `json:"timeout"`
	Out             string `json:"out"`
	Format          string `json:"format"`
	MaxNodes        int    `json:"max_nodes"`
	MaxDuration     string `json:"max_duration"`
}

func defaultConfig() Config {
	return Config{
		Workers:   24,
		Depth:     3,
		Timeout:   "5m",
		Out:       "recon-out",
		Format:    "json",
		MaxNodes:  5000,
		MaxDuration: "0", // 0 = no limit
	}
}

func loadConfig(path string) (Config, error) {
	cfg := defaultConfig()
	if path == "" {
		return cfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	return cfg, nil
}

// ---------------------------------------------------------------- graph types

type Kind string

const (
	KDiscord Kind = "discord_id"
	KUser    Kind = "username"
	KEmail   Kind = "email"
	KPhone   Kind = "phone"
	KSteam   Kind = "steam_id"
	KDomain  Kind = "domain"
	KIP      Kind = "ip"
	KAvatar  Kind = "avatar"
	KName    Kind = "real_name"
	KBio     Kind = "bio_text"
)

type Node struct {
	Kind  Kind
	Value string
	Depth int
	Meta  map[string]string
}

func (n *Node) key() string { return string(n.Kind) + ":" + n.Value }

type Edge struct {
	From, To string
	Source   string
	Note     string
}

type Finding struct {
	Kind  Kind
	Value string
	Note  string
}

type Engine struct {
	mu       sync.Mutex
	nodes    map[string]*Node
	edges    []Edge
	seen     map[string]bool
	pivoted  map[string]bool
	workers  int
	maxDepth int
	maxNodes int
	http     *http.Client
	limiters map[string]*rate.Limiter
	limMu    sync.Mutex
	hits     int64
	misses   int64
	skipped  int64
	start    time.Time
	maxDur   time.Duration
}

// ------------------------------------------------------------------ pivoting

type pivotDef struct {
	Name    string
	Kinds   []Kind
	Key     string // required env var; empty = none
	Timeout time.Duration
	Fn      func(ctx context.Context, e *Engine, n *Node) ([]Finding, error)
}

var registry []pivotDef

func register(p pivotDef) { registry = append(registry, p) }

func (e *Engine) limiter(host string) *rate.Limiter {
	e.limMu.Lock()
	defer e.limMu.Unlock()
	if l, ok := e.limiters[host]; ok {
		return l
	}
	l := rate.NewLimiter(rate.Limit(3), 4)
	e.limiters[host] = l
	return l
}

func (e *Engine) fetch(ctx context.Context, rawurl string, hdr map[string]string) ([]byte, int, error) {
	u, err := url.Parse(rawurl)
	if err != nil {
		return nil, 0, err
	}
	if err := e.limiter(u.Host).Wait(ctx); err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawurl, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "recon/"+version+" (+osint)")
	req.Header.Set("Accept", "application/json, text/html, application/xml;q=0.9, */*;q=0.8")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return body, resp.StatusCode, err
}

func (e *Engine) fetchJSON(ctx context.Context, rawurl string, hdr map[string]string, out any) (int, error) {
	body, code, err := e.fetch(ctx, rawurl, hdr)
	if err != nil {
		return code, err
	}
	if code >= 400 {
		return code, fmt.Errorf("http %d", code)
	}
	return code, json.Unmarshal(body, out)
}

func (e *Engine) nodeCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.nodes)
}

func (e *Engine) runPivots(ctx context.Context, n *Node) []Finding {
	var out []Finding
	for _, p := range registry {
		if !containsKind(p.Kinds, n.Kind) {
			continue
		}
		pk := n.key() + "|" + p.Name
		e.mu.Lock()
		if e.pivoted[pk] {
			e.mu.Unlock()
			continue
		}
		e.pivoted[pk] = true
		e.mu.Unlock()

		if p.Key != "" && os.Getenv(p.Key) == "" {
			e.skipped++
			continue
		}
		to := p.Timeout
		if to == 0 {
			to = 12 * time.Second
		}
		cctx, cancel := context.WithTimeout(ctx, to)
		found, err := p.Fn(cctx, e, n)
		cancel()
		if err != nil && len(found) == 0 {
			continue
		}
		for i := range found {
			found[i].Note = strings.TrimSpace(p.Name + ": " + found[i].Note)
		}
		out = append(out, found...)
	}
	return out
}

func containsKind(kinds []Kind, k Kind) bool {
	for _, x := range kinds {
		if x == k {
			return true
		}
	}
	return false
}

// --------------------------------------------------------------- engine loop

func (e *Engine) record(parent *Node, f Finding) *Node {
	kind, val := normalize(f.Kind, f.Value)
	if val == "" {
		return nil
	}
	key := string(kind) + ":" + val

	e.mu.Lock()
	if e.nodeCount() >= e.maxNodes {
		e.mu.Unlock()
		return nil
	}
	if e.seen[key] {
		e.edges = append(e.edges, Edge{From: parent.key(), To: key, Source: f.Note, Note: "(seen)"})
		e.mu.Unlock()
		return nil
	}
	child := &Node{Kind: kind, Value: val, Depth: parent.Depth + 1}
	e.seen[key] = true
	e.nodes[key] = child
	e.edges = append(e.edges, Edge{From: parent.key(), To: key, Source: f.Note})
	e.mu.Unlock()
	return child
}

func (e *Engine) processLevel(ctx context.Context, level []*Node) []*Node {
	jobs := make(chan *Node)
	var mu sync.Mutex
	var next []*Node
	var wg sync.WaitGroup

	for i := 0; i < e.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				if e.maxDur > 0 && time.Since(e.start) > e.maxDur {
					return
				}
				for _, f := range e.runPivots(ctx, n) {
					if child := e.record(n, f); child != nil && child.Depth <= e.maxDepth {
						mu.Lock()
						next = append(next, child)
						mu.Unlock()
					}
				}
			}
		}()
	}
	for _, n := range level {
		jobs <- n
	}
	close(jobs)
	wg.Wait()
	return next
}

// ------------------------------------------------------------------ pivots

func init() {
	// --- snowflake metadata (offline) ---
	register(pivotDef{
		Name:  "snowflake",
		Kinds: []Kind{KDiscord},
		Fn: func(ctx context.Context, e *Engine, n *Node) ([]Finding, error) {
			ms, err := strconv.ParseInt(n.Value, 10, 64)
			if err != nil {
				return nil, err
			}
			ts := (ms >> 22) + 1420070400000
			created := time.UnixMilli(ts).UTC()
			n.Meta = map[string]string{
				"created_utc": created.Format(time.RFC3339),
				"age_days":    strconv.Itoa(int(time.Since(created).Hours() / 24)),
				"worker_id":   strconv.FormatInt((ms>>17)&0x1F, 10),
				"process_id":  strconv.FormatInt((ms>>12)&0x1F, 10),
				"increment":   strconv.FormatInt(ms&0xFFF, 10),
			}
			return nil, nil
		},
	})

	// --- Discord profile (bot token, else public community API) ---
	register(pivotDef{
		Name:  "discord-profile",
		Kinds: []Kind{KDiscord},
		Fn: func(ctx context.Context, e *Engine, n *Node) ([]Finding, error) {
			var body []byte
			if tok := os.Getenv("DISCORD_BOT_TOKEN"); tok != "" {
				hdr := map[string]string{"Authorization": "Bot " + tok}
				b, code, err := e.fetch(ctx, "https://discord.com/api/v10/users/"+n.Value, hdr)
				if err == nil && code < 400 {
					body = b
				}
			}
			if body == nil {
				b, code, err := e.fetch(ctx, "https://discord.id/api/v2/user/"+n.Value, nil)
				if err != nil || code >= 400 {
					return nil, errors.New("no profile")
				}
				body = b
			}
			var p struct {
				User struct {
					Username   string `json:"username"`
					GlobalName string `json:"global_name"`
					Avatar     string `json:"avatar"`
					Banner     string `json:"banner"`
					ID         string `json:"id"`
				} `json:"user"`
				ConnectedAccounts []struct {
					Type string `json:"type"`
					Name string `json:"name"`
				} `json:"connected_accounts"`
				User2 *struct {
					Username   string `json:"username_2"`
					GlobalName string `json:"global_name_2"`
					Avatar     string `json:"avatar_2"`
				} `json:"user_2"`
			}
			_ = json.Unmarshal(body, &p)

			var out []Finding
			usr := p.User
			if usr.Username == "" && p.User2 != nil {
				usr.Username, usr.GlobalName, usr.Avatar = p.User2.Username, p.User2.GlobalName, p.User2.Avatar
			}
			if usr.Username != "" {
				out = append(out, Finding{KUser, usr.Username, "profile username"})
			}
			if usr.GlobalName != "" && usr.GlobalName != usr.Username {
				out = append(out, Finding{KName, usr.GlobalName, "profile display name"})
			}
			if usr.Avatar != "" {
				ext := "png"
				if strings.HasPrefix(usr.Avatar, "a_") {
					ext = "gif"
				}
				out = append(out, Finding{KAvatar,
					fmt.Sprintf("https://cdn.discordapp.com/avatars/%s/%s.%s", n.Value, usr.Avatar, ext),
					"avatar"})
			}
			if usr.Banner != "" {
				out = append(out, Finding{KAvatar,
					fmt.Sprintf("https://cdn.discordapp.com/banners/%s/%s.png", n.Value, usr.Banner),
					"banner"})
			}
			for _, ca := range p.ConnectedAccounts {
				switch strings.ToLower(ca.Type) {
				case "github", "twitter", "steam", "twitch", "spotify", "reddit", "youtube":
					out = append(out, Finding{KUser, ca.Name, "connected " + ca.Type})
				}
			}
			return out, nil
		},
	})

	// --- breach / FiveM / DSA via Cord.cat ---
	register(pivotDef{
		Name:  "cordcat",
		Kinds: []Kind{KDiscord},
		Key:   "CORDCAT_API_KEY",
		Fn: func(ctx context.Context, e *Engine, n *Node) ([]Finding, error) {
			var r struct {
				Breach struct {
					Count    int `json:"count"`
					Accounts []struct {
						Email    string `json:"email"`
						Username string `json:"username"`
						IP       string `json:"ip"`
					} `json:"accounts"`
				} `json:"breach"`
				FiveM struct {
					Records []struct {
						Name     string `json:"name"`
						License  string `json:"license"`
						Steam    string `json:"steam"`
						GeoIP    string `json:"geoip"`
					} `json:"records"`
				} `json:"fivem"`
			}
			code, err := e.fetchJSON(ctx,
				"https://api.cord.cat/v2/query/"+n.Value,
				map[string]string{"X-API-Key": os.Getenv("CORDCAT_API_KEY")}, &r)
			if err != nil {
				return nil, fmt.Errorf("cordcat %d", code)
			}
			var out []Finding
			for _, a := range r.Breach.Accounts {
				if a.Email != "" {
					out = append(out, Finding{KEmail, a.Email, "breach record"})
				}
				if a.Username != "" {
					out = append(out, Finding{KUser, a.Username, "breach record"})
				}
				if a.IP != "" {
					out = append(out, Finding{KIP, a.IP, "breach record"})
				}
			}
			for _, f := range r.FiveM.Records {
				if f.Steam != "" {
					out = append(out, Finding{KSteam, strings.TrimPrefix(f.Steam, "steam:"), "fivem record"})
				}
				if f.GeoIP != "" {
					out = append(out, Finding{KDomain, f.GeoIP, "fivem geoip"})
				}
			}
			return out, nil
		},
	})

	// --- HIBP ---
	register(pivotDef{
		Name:  "hibp",
		Kinds: []Kind{KEmail},
		Key:   "HIBP_API_KEY",
		Fn: func(ctx context.Context, e *Engine, n *Node) ([]Finding, error) {
			var r []struct {
				Name  string `json:"Name"`
				Title string `json:"Title"`
			}
			code, err := e.fetchJSON(ctx,
				"https://haveibeenpwned.com/api/v3/breachedaccount/"+url.PathEscape(n.Value)+"?truncateResponse=false",
				map[string]string{"hibp-api-key": os.Getenv("HIBP_API_KEY")}, &r)
			if code == 404 {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			var out []Finding
			for _, b := range r {
				out = append(out, Finding{KBio, b.Title, "breach: " + b.Name})
			}
			return out, nil
		},
	})

	// --- Gravatar ---
	register(pivotDef{
		Name:  "gravatar",
		Kinds: []Kind{KEmail},
		Fn: func(ctx context.Context, e *Engine, n *Node) ([]Finding, error) {
			sum := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(n.Value))))
			h := hex.EncodeToString(sum[:])
			var r struct {
				Entry []struct {
					DisplayName  string `json:"displayName"`
					PreferredUN  string `json:"preferredUsername"`
					Accounts     []struct {
						Shortname string `json:"shortname"`
						Username  string `json:"username"`
						URL       string `json:"url"`
					} `json:"accounts"`
					URLs []struct {
						Title string `json:"title"`
						Value string `json:"value"`
					} `json:"urls"`
				} `json:"entry"`
			}
			code, err := e.fetchJSON(ctx, "https://gravatar.com/"+h+".json", nil, &r)
			if err != nil || code >= 400 || len(r.Entry) == 0 {
				return nil, err
			}
			ent := r.Entry[0]
			var out []Finding
			if ent.DisplayName != "" {
				out = append(out, Finding{KName, ent.DisplayName, "gravatar name"})
			}
			if ent.PreferredUN != "" {
				out = append(out, Finding{KUser, ent.PreferredUN, "gravatar username"})
			}
			for _, a := range ent.Accounts {
				if a.Username != "" {
					out = append(out, Finding{KUser, a.Username, "gravatar " + a.Shortname})
				}
			}
			for _, u := range ent.URLs {
				if dom := domainOf(u.Value); dom != "" {
					out = append(out, Finding{KDomain, dom, "gravatar url: " + u.Title})
				}
			}
			return out, nil
		},
	})

	// --- email domain intel ---
	register(pivotDef{
		Name:  "email-domain",
		Kinds: []Kind{KEmail},
		Fn: func(ctx context.Context, e *Engine, n *Node) ([]Finding, error) {
			at := strings.LastIndex(n.Value, "@")
			if at < 0 {
				return nil, nil
			}
			return []Finding{{KDomain, n.Value[at+1:], "email domain"}}, nil
		},
	})

	// --- MX / DNS ---
	register(pivotDef{
		Name:  "dns",
		Kinds: []Kind{KDomain},
		Fn: func(ctx context.Context, e *Engine, n *Node) ([]Finding, error) {
			var out []Finding
			mx, _ := net.LookupMX(n.Value)
			for _, m := range mx {
				out = append(out, Finding{KDomain, strings.TrimSuffix(m.Host, "."), "mx host"})
			}
			txt, _ := net.LookupTXT(n.Value)
			for _, t := range txt {
				if strings.HasPrefix(t, "v=spf1") {
					out = append(out, Finding{KBio, t, "spf record"})
				}
			}
			return out, nil
		},
	})

	// --- phone ---
	register(pivotDef{
		Name:  "phone",
		Kinds: []Kind{KPhone},
		Fn: func(ctx context.Context, e *Engine, n *Node) ([]Finding, error) {
			num, err := phonenumbers.Parse(n.Value, "US")
			if err != nil {
				return nil, err
			}
			e164 := phonenumbers.Format(num, phonenumbers.E164)
			if e164 != n.Value {
				return []Finding{{KPhone, e164, "normalised e164"}}, nil
			}
			region := phonenumbers.GetRegionCodeForNumber(num)
			carrier, _ := phonenumbers.GetCarrierForNumber(num, "en")
			line := phoneTypeString(phonenumbers.GetNumberType(num))
			var out []Finding
			if region != "" {
				out = append(out, Finding{KBio, region, "phone region"})
			}
			if carrier != "" {
				out = append(out, Finding{KBio, carrier, "phone carrier"})
			}
			out = append(out, Finding{KBio, line, "line type"})
			tzs, _ := phonenumbers.GetTimezonesForNumber(num)
			for _, tz := range tzs {
				out = append(out, Finding{KBio, tz, "phone timezone"})
			}
			return out, nil
		},
	})

	// --- GitHub ---
	register(pivotDef{
		Name:  "github",
		Kinds: []Kind{KUser},
		Fn: func(ctx context.Context, e *Engine, n *Node) ([]Finding, error) {
			hdr := map[string]string{}
			if t := os.Getenv("GITHUB_TOKEN"); t != "" {
				hdr["Authorization"] = "Bearer " + t
			}
			var r struct {
				Login     string `json:"login"`
				Name      string `json:"name"`
				Email     string `json:"email"`
				Blog      string `json:"blog"`
				Location  string `json:"location"`
				Company   string `json:"company"`
				Twitter   string `json:"twitter_username"`
				AvatarURL string `json:"avatar_url"`
			}
			code, err := e.fetchJSON(ctx, "https://api.github.com/users/"+url.PathEscape(n.Value), hdr, &r)
			if err != nil || code >= 400 {
				return nil, err
			}
			var out []Finding
			if r.Name != "" {
				out = append(out, Finding{KName, r.Name, "github name"})
			}
			if r.Email != "" {
				out = append(out, Finding{KEmail, r.Email, "github email"})
			}
			if r.Twitter != "" {
				out = append(out, Finding{KUser, r.Twitter, "github twitter"})
			}
			if r.Location != "" {
				out = append(out, Finding{KBio, r.Location, "github location"})
			}
			if r.Company != "" {
				out = append(out, Finding{KBio, r.Company, "github company"})
			}
			if dom := domainOf(r.Blog); dom != "" {
				out = append(out, Finding{KDomain, dom, "github blog"})
			}
			if r.AvatarURL != "" {
				out = append(out, Finding{KAvatar, r.AvatarURL, "github avatar"})
			}
			return out, nil
		},
	})

	// --- Steam vanity ---
	register(pivotDef{
		Name:  "steam-vanity",
		Kinds: []Kind{KUser},
		Fn: func(ctx context.Context, e *Engine, n *Node) ([]Finding, error) {
			body, code, err := e.fetch(ctx, "https://steamcommunity.com/id/"+url.PathEscape(n.Value)+"/?xml=1", nil)
			if err != nil || code >= 400 {
				return nil, err
			}
			var r struct {
				SteamID64 string `xml:"steamID64"`
				SteamID   string `xml:"steamID"`
				RealName  string `xml:"realname"`
				Location  string `xml:"location"`
			}
			if xml.Unmarshal(body, &r) != nil || r.SteamID64 == "" {
				return nil, nil
			}
			var out []Finding
			out = append(out, Finding{KSteam, r.SteamID64, "steam profile"})
			if r.RealName != "" {
				out = append(out, Finding{KName, r.RealName, "steam real name"})
			}
			if r.Location != "" {
				out = append(out, Finding{KBio, r.Location, "steam location"})
			}
			return out, nil
		},
	})

	// --- username enumeration across platforms ---
	register(pivotDef{
		Name:  "platforms",
		Kinds: []Kind{KUser},
		Fn: func(ctx context.Context, e *Engine, n *Node) ([]Finding, error) {
			plats, err := loadPlatforms()
			if err != nil {
				return nil, err
			}
			var out []Finding
			var mu sync.Mutex
			var wg sync.WaitGroup
			sem := make(chan struct{}, 12)
			for _, p := range plats {
				wg.Add(1)
				sem <- struct{}{}
				go func(p platform) {
					defer wg.Done()
					defer func() { <-sem }()
					raw := strings.ReplaceAll(p.URL, "{u}", url.PathEscape(n.Value))
					body, code, err := e.fetch(ctx, raw, nil)
					if err != nil {
						return
					}
					if !statusMatch(code, p.Found) {
						return
					}
					if p.BodyMatch != "" && !bodyMatch(body, p.BodyMatch) {
						return
					}
					if p.BodyNotMatch != "" && bodyMatch(body, p.BodyNotMatch) {
						return
					}
					mu.Lock()
					out = append(out, Finding{KBio, raw, "account: " + p.Name})
					mu.Unlock()
				}(p)
			}
			wg.Wait()
			return out, nil
		},
	})
}

func statusMatch(code int, codes []int) bool {
	for _, c := range codes {
		if c == code {
			return true
		}
	}
	return false
}

func bodyMatch(body []byte, pattern string) bool {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	return re.Match(body)
}

type platform struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Found       []int  `json:"found"`
	BodyMatch   string `json:"body_match,omitempty"`
	BodyNotMatch string `json:"body_not_match,omitempty"`
}

func loadPlatforms() ([]platform, error) {
	data, err := platformFS.ReadFile("platforms.json")
	if err != nil {
		return nil, err
	}
	var p []platform
	return p, json.Unmarshal(data, &p)
}

// ----------------------------------------------------------------- helpers

func normalize(k Kind, v string) (Kind, string) {
	v = strings.TrimSpace(v)
	switch k {
	case KDiscord:
		if !reDiscord.MatchString(v) {
			return k, ""
		}
		return k, v
	case KEmail:
		v = strings.ToLower(v)
		if !reEmail.MatchString(v) {
			return k, ""
		}
		return k, v
	case KPhone:
		if !rePhone.MatchString(v) {
			return k, ""
		}
		return k, v
	case KUser:
		v = strings.ToLower(v)
		if !reUser.MatchString(v) {
			return k, ""
		}
		return k, v
	case KDomain:
		v = strings.ToLower(v)
		v = strings.TrimPrefix(v, "www.")
		return k, v
	case KSteam:
		return k, strings.TrimSpace(v)
	default:
		return k, v
	}
}

var (
	reDiscord = regexp.MustCompile(`^\d{17,20}$`)
	reEmail   = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$`)
	rePhone   = regexp.MustCompile(`^\+?[\d][\d\s\-().]{6,}$`)
	reHost    = regexp.MustCompile(`^(?:https?://)?([a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+)(/.*)?$`)
	reUser    = regexp.MustCompile(`^[A-Za-z0-9_.\-]{2,32}$`)
)

func classify(raw string) (*Node, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty")
	}
	switch {
	case reDiscord.MatchString(raw):
		return &Node{Kind: KDiscord, Value: raw}, nil
	case reEmail.MatchString(raw):
		return &Node{Kind: KEmail, Value: strings.ToLower(raw)}, nil
	case rePhone.MatchString(raw) && len(regexp.MustCompile(`\d`).FindAllString(raw, -1)) >= 7:
		return &Node{Kind: KPhone, Value: strings.ReplaceAll(raw, " ", "")}, nil
	case strings.HasPrefix(raw, "http://"), strings.HasPrefix(raw, "https://"):
		d := domainOf(raw)
		if d == "" {
			return nil, errors.New("bad url")
		}
		return &Node{Kind: KDomain, Value: d}, nil
	case reUser.MatchString(raw):
		return &Node{Kind: KUser, Value: strings.ToLower(raw)}, nil
	}
	return nil, fmt.Errorf("unrecognised input: %s", raw)
}

func phoneTypeString(t phonenumbers.PhoneNumberType) string {
	switch t {
	case phonenumbers.FIXED_LINE:
		return "fixed_line"
	case phonenumbers.MOBILE:
		return "mobile"
	case phonenumbers.FIXED_LINE_OR_MOBILE:
		return "fixed_line_or_mobile"
	case phonenumbers.TOLL_FREE:
		return "toll_free"
	case phonenumbers.PREMIUM_RATE:
		return "premium_rate"
	case phonenumbers.SHARED_COST:
		return "shared_cost"
	case phonenumbers.VOIP:
		return "voip"
	case phonenumbers.PERSONAL_NUMBER:
		return "personal_number"
	case phonenumbers.PAGER:
		return "pager"
	case phonenumbers.UAN:
		return "uan"
	case phonenumbers.VOICEMAIL:
		return "voicemail"
	case phonenumbers.UNKNOWN:
		return "unknown"
	default:
		return "unknown"
	}
}

func domainOf(raw string) string {
	if raw == "" {
		return ""
	}
	m := reHost.FindStringSubmatch(strings.ToLower(strings.TrimSpace(raw)))
	if m == nil {
		return ""
	}
	return strings.TrimPrefix(m[1], "www.")
}

// ------------------------------------------------------------------ output

func (e *Engine) writeReport(dir, seed string, elapsed time.Duration, format string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	e.mu.Lock()
	keys := make([]string, 0, len(e.nodes))
	for k := range e.nodes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := e.nodes[keys[i]], e.nodes[keys[j]]
		if a.Depth != b.Depth {
			return a.Depth < b.Depth
		}
		return keys[i] < keys[j]
	})
	edges := make([]Edge, len(e.edges))
	copy(edges, e.edges)
	nodes := make(map[string]*Node, len(e.nodes))
	for k, v := range e.nodes {
		nodes[k] = v
	}
	e.mu.Unlock()

	switch format {
	case "json":
		return e.writeJSON(dir, seed, elapsed, nodes, edges)
	case "csv":
		return e.writeCSV(dir, seed, elapsed, nodes, edges)
	case "html":
		return e.writeHTML(dir, seed, elapsed, nodes, edges)
	case "md":
		return e.writeMD(dir, seed, elapsed, nodes, edges)
	default:
		return fmt.Errorf("unknown format: %s", format)
	}
}

func (e *Engine) writeJSON(dir, seed string, elapsed time.Duration, nodes map[string]*Node, edges []Edge) error {
	graph := map[string]any{"seed": seed, "nodes": nodes, "edges": edges}
	gj, err := json.MarshalIndent(graph, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "graph.json"), gj, 0o644)
}

func (e *Engine) writeCSV(dir, seed string, elapsed time.Duration, nodes map[string]*Node, edges []Edge) error {
	nf, err := os.Create(filepath.Join(dir, "nodes.csv"))
	if err != nil {
		return err
	}
	defer nf.Close()
	w := csv.NewWriter(nf)
	w.Write([]string{"kind", "value", "depth"})
	keys := make([]string, 0, len(nodes))
	for k := range nodes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		n := nodes[k]
		w.Write([]string{string(n.Kind), n.Value, strconv.Itoa(n.Depth)})
	}
	w.Flush()

	ef, err := os.Create(filepath.Join(dir, "edges.csv"))
	if err != nil {
		return err
	}
	defer ef.Close()
	ew := csv.NewWriter(ef)
	ew.Write([]string{"from", "to", "source", "note"})
	for _, ed := range edges {
		ew.Write([]string{ed.From, ed.To, ed.Source, ed.Note})
	}
	ew.Flush()
	return nil
}

var htmlTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>recon report</title>
<style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem;line-height:1.5}
table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #ccc;padding:6px 8px;text-align:left;font-size:0.9rem}
th{background:#eee}tr:nth-child(even){background:#fafafa}.badge{display:inline-block;padding:1px 6px;border-radius:9px;background:#eef;font-size:0.75rem;margin-left:4px}
a{color:#0366d6;text-decoration:none}a:hover{text-decoration:underline}
h1{font-size:1.5rem}meta{color:#666}</style></head>
<body>
<h1>recon report</h1>
<p><b>Seed:</b> <code>{{.Seed}}</code> &nbsp; <b>Generated:</b> {{.Generated}} &nbsp; <b>Elapsed:</b> {{.Elapsed}} &nbsp; <b>Nodes:</b> {{.NodeCount}}</p>
<table><thead><tr><th>depth</th><th>kind</th><th>value</th></tr></thead><tbody>
{{range .Nodes}}<tr><td>{{.Depth}}</td><td><span class="badge">{{.Kind}}</span></td><td><code>{{.Value}}</code></td></tr>{{end}}
</tbody></table>
<h2>Provenance</h2>
<table><thead><tr><th>from</th><th>to</th><th>source</th></tr></thead><tbody>
{{range .Edges}}<tr><td><code>{{.From}}</code></td><td><code>{{.To}}</code></td><td>{{.Source}}</td></tr>{{end}}
</tbody></table>
</body></html>`))

type htmlRow struct {
	Depth int
	Kind  string
	Value string
}

func (e *Engine) writeHTML(dir, seed string, elapsed time.Duration, nodes map[string]*Node, edges []Edge) error {
	keys := make([]string, 0, len(nodes))
	for k := range nodes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]htmlRow, 0, len(keys))
	for _, k := range keys {
		n := nodes[k]
		rows = append(rows, htmlRow{Depth: n.Depth, Kind: string(n.Kind), Value: n.Value})
	}
	data := struct {
		Seed       string
		Generated  string
		Elapsed    string
		NodeCount  int
		Nodes      []htmlRow
		Edges      []Edge
	}{
		Seed:       seed,
		Generated:  time.Now().UTC().Format(time.RFC3339),
		Elapsed:    elapsed.Round(time.Millisecond).String(),
		NodeCount:  len(nodes),
		Nodes:      rows,
		Edges:      edges,
	}
	var sb strings.Builder
	if err := htmlTmpl.Execute(&sb, data); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "report.html"), []byte(sb.String()), 0o644)
}

func (e *Engine) writeMD(dir, seed string, elapsed time.Duration, nodes map[string]*Node, edges []Edge) error {
	keys := make([]string, 0, len(nodes))
	for k := range nodes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := nodes[keys[i]], nodes[keys[j]]
		if a.Depth != b.Depth {
			return a.Depth < b.Depth
		}
		return keys[i] < keys[j]
	})

	var md strings.Builder
	fmt.Fprintf(&md, "# recon report\n\n**Seed:** `%s`  \n**Generated:** %s  \n**Elapsed:** %s  \n**Nodes:** %d  \n\n",
		seed, time.Now().UTC().Format(time.RFC3339), elapsed.Round(time.Millisecond), len(nodes))
	fmt.Fprintf(&md, "| depth | kind | value |\n|---|---|---|\n")
	for _, k := range keys {
		n := nodes[k]
		v := n.Value
		if len(v) > 90 {
			v = v[:87] + "..."
		}
		fmt.Fprintf(&md, "| %d | %s | `%s` |\n", n.Depth, n.Kind, v)
	}
	md.WriteString("\n## Provenance\n\n| from | to | source |\n|---|---|---|\n")
	for _, ed := range edges {
		fmt.Fprintf(&md, "| `%s` | `%s` | %s |\n", ed.From, ed.To, ed.Source)
	}
	return os.WriteFile(filepath.Join(dir, "report.md"), []byte(md.String()), 0o644)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// -------------------------------------------------------------------- main

func main() {
	var (
		seed       = flag.String("seed", "", "seed: discord id, username, email, phone, domain or URL")
		file       = flag.String("file", "", "file with one seed per line")
		depth      = flag.Int("depth", 3, "max pivot depth")
		workers    = flag.Int("workers", 24, "concurrent workers")
		timeout    = flag.Duration("timeout", 5*time.Minute, "global timeout")
		out        = flag.String("out", "recon-out", "output directory")
		format     = flag.String("format", "json", "output format: json, csv, html, md")
		config     = flag.String("config", "", "config file (JSON) with API keys and settings")
		maxNodes   = flag.Int("max-nodes", 5000, "maximum nodes before stopping (safety limit)")
		maxDur     = flag.Duration("max-duration", 0, "maximum runtime before stopping (0 = none)")
		quiet      = flag.Bool("quiet", false, "suppress progress")
		showVer    = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *showVer {
		fmt.Println("recon", version)
		os.Exit(0)
	}

	cfg, err := loadConfig(*config)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	// CLI overrides config
	if *depth != 3 {
		cfg.Depth = *depth
	}
	if *workers != 24 {
		cfg.Workers = *workers
	}
	if *timeout != 5*time.Minute {
		cfg.Timeout = (*timeout).String()
	}
	if *out != "recon-out" {
		cfg.Out = *out
	}
	if *format != "json" {
		cfg.Format = *format
	}
	if *maxNodes != 5000 {
		cfg.MaxNodes = *maxNodes
	}
	if *maxDur != 0 {
		cfg.MaxDuration = (*maxDur).String()
	}

	var seeds []string
	if *seed != "" {
		seeds = append(seeds, *seed)
	}
	if *file != "" {
		f, err := os.Open(*file)
		if err != nil {
			die("open seed file: %v", err)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if s := strings.TrimSpace(sc.Text()); s != "" && !strings.HasPrefix(s, "#") {
				seeds = append(seeds, s)
			}
		}
		f.Close()
	}
	if len(seeds) == 0 {
		fmt.Fprintln(os.Stderr, "usage: recon -seed <id|user|email|phone|domain> [-depth 3]")
		flag.PrintDefaults()
		os.Exit(2)
	}

	gTimeout, err := time.ParseDuration(cfg.Timeout)
	if err != nil {
		die("invalid timeout %q: %v", cfg.Timeout, err)
	}
	parsedMaxDur, err := time.ParseDuration(cfg.MaxDuration)
	if err != nil {
		die("invalid max-duration %q: %v", cfg.MaxDuration, err)
	}

	e := &Engine{
		nodes:    map[string]*Node{},
		seen:     map[string]bool{},
		pivoted:  map[string]bool{},
		limiters: map[string]*rate.Limiter{},
		workers:  cfg.Workers,
		maxDepth: cfg.Depth,
		maxNodes: cfg.MaxNodes,
		http: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(r *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		start:  time.Now(),
		maxDur: parsedMaxDur,
	}

	ctx, cancel := context.WithTimeout(context.Background(), gTimeout)
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; cancel() }()

	var frontier []*Node
	for _, s := range seeds {
		n, err := classify(s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "skip %q: %v\n", s, err)
			continue
		}
		key := n.key()
		if e.seen[key] {
			continue
		}
		e.seen[key] = true
		e.nodes[key] = n
		frontier = append(frontier, n)
	}
	if len(frontier) == 0 {
		die("no valid seeds")
	}

	start := time.Now()
	if !*quiet {
		fmt.Fprintf(os.Stderr, "recon %s — %d seed(s), depth %d, %d workers, max %d nodes\n", version, len(frontier), cfg.Depth, cfg.Workers, cfg.MaxNodes)
	}

	for d := 0; d <= cfg.Depth && len(frontier) > 0; d++ {
		if !*quiet {
			fmt.Fprintf(os.Stderr, "  depth %d: %d node(s)\n", d, len(frontier))
		}
		frontier = e.processLevel(ctx, frontier)
		if e.maxDur > 0 && time.Since(start) > e.maxDur {
			if !*quiet {
				fmt.Fprintf(os.Stderr, "  max duration reached, stopping early\n")
			}
			break
		}
	}
	elapsed := time.Since(start)

	if err := e.writeReport(cfg.Out, strings.Join(seeds, ","), elapsed, cfg.Format); err != nil {
		die("write report: %v", err)
	}

	e.mu.Lock()
	total := len(e.nodes)
	edges := len(e.edges)
	e.mu.Unlock()
	if !*quiet {
		fmt.Fprintf(os.Stderr, "done: %d nodes, %d edges in %s → %s\n", total, edges, elapsed.Round(time.Millisecond), cfg.Out)
	}
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+f+"\n", a...)
	os.Exit(1)
}
