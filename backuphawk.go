// BackupHawk - per-domain content discovery fuzzer
//
// Generates a domain-aware wordlist of likely backup / archive / config
// filenames (e.g. example.tar.gz, example-backup.zip, htdocs.rar,
// www.example.sql, example.com.cfg ...) plus a list of common exposed
// files (.git, .env, .svn, wp-config backups ...) and probes them over
// HTTP(S) with a concurrent worker pool, rendering a live terminal
// dashboard: a fixed ASCII logo, a fixed progress bar + results counter,
// and a scrolling 10-line activity log underneath — all pinned in place.
//
// Intended for authorized security testing / bug bounty recon only.
//
// Build:
//
//	go build -o backuphawk backuphawk.go
//
// Usage:
//
//	./backuphawk -d example.com
//	./backuphawk -d https://example.com/app/v2/            # any path level
//	./backuphawk -d example.com -p /admin/,/backup/ -walk  # extra base paths
//	./backuphawk -d example.com -mc 200,403                # only show 200 / 403
//	./backuphawk -l domains.txt -o results.txt -c 40
//
// If -o is not given, hits are saved to bh_out_<random>.txt
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------
// Wordlist generation
// ---------------------------------------------------------------------

var baseWords = []string{
	"www", "html", "htdocs", "public_html", "web", "site", "backup",
	"backups", "old", "old_site", "new", "dev", "staging", "stage",
	"test", "tmp", "temp", "data", "database", "db", "dump", "dumps",
	"export", "archive", "archives", "src", "source", "release",
	"build", "app", "root", "home", "full", "complete", "config",
	"conf", "settings", "env", "prod", "production", "current",
	"latest", "final", "copy", "www-data", "wp", "wordpress", "cms",
	"admin", "private", "files", "upload", "uploads", "assets",
	"static", "storage", "media",
	// added
	"wwwroot", "webroot", "website", "public", "mysql", "sql", "users",
	"master", "default", "index", "api", "docker", "dist", "portal",
	"blog", "shop", "store", "mail", "ftp", "git", "code", "project",
	"bak", "web_backup", "site_backup", "backup_old", "new_site",
	"2023", "2024", "2025", "2026",
}

var archiveExts = []string{
	"tar.gz", "tgz", "tar.bz2", "tbz2", "tar", "zip", "rar", "7z", "7ze",
	"gz", "bz2", "xz", "zst", "tar.xz", "tar.zst", "lzma", "lz4",
}

var dbExts = []string{
	"sql", "sql.gz", "sql.zip", "sql.tar.gz", "sql.bz2", "sql.xz", "sql.7z",
	"sql.rar", "sqlite", "sqlite3", "db", "bak", "mdb", "dump", "dmp",
	"mdf", "bacpac", "rdb",
}

var configExts = []string{
	"cfg", "conf", "ini", "yml", "yaml", "json", "xml", "env", "properties",
	"toml", "config", "inc", "dist", "sample", "example",
	"php.bak", "php.old", "php.orig", "php.save", "php.swp", "php.txt",
}

var miscExts = []string{
	"bak", "backup", "old", "orig", "save", "swp", "log", "txt", "csv",
	"bkp", "back", "tmp", "copy",
}

var allExts = dedupe(concat(archiveExts, dbExts, configExts, miscExts))

// ---------------------------------------------------------------------
// Common exposed files / directories (probed as-is, not combined with the
// domain stems). Items with a signature get verified against the body so
// a generic 200 page isn't reported as a real leak.
// ---------------------------------------------------------------------

type commonItem struct {
	Path     string
	Prefixes []string // body (trimmed, lowercased) must start with one of these
	Contains []string // body (lowercased) must contain one of these
	Magic    []byte   // body must start with these raw bytes
	Soft     bool     // mismatch => UNKNOWN instead of SUSPICIOUS (e.g. directories)
}

func (c commonItem) hasCheck() bool {
	return len(c.Prefixes) > 0 || len(c.Contains) > 0 || len(c.Magic) > 0
}

var sqliteMagic = []byte("SQLite format 3\x00")

var dirListing = []string{"index of /", "directory listing for", "<title>index of"}

var commonItems = []commonItem{
	// --- version control ---
	{Path: ".git/HEAD", Prefixes: []string{"ref:"}},
	{Path: ".git/config", Contains: []string{"[core]", "[remote"}},
	{Path: ".git/index", Magic: []byte("DIRC")},
	{Path: ".git/packed-refs", Contains: []string{"pack-refs", "refs/"}},
	{Path: ".git/logs/HEAD", Contains: []string{"commit", "clone", "checkout"}},
	{Path: ".git/", Contains: dirListing, Soft: true},
	{Path: ".gitignore"},
	{Path: ".gitmodules", Contains: []string{"[submodule"}},
	{Path: ".svn/entries"},
	{Path: ".svn/wc.db", Magic: sqliteMagic},
	{Path: ".svn/", Contains: dirListing, Soft: true},
	{Path: ".hg/hgrc", Contains: []string{"[paths]", "[ui]"}},
	{Path: ".hg/", Contains: dirListing, Soft: true},
	{Path: ".bzr/README", Contains: []string{"bazaar"}},
	{Path: "CVS/Root"},

	// --- environment / secrets ---
	{Path: ".env", Contains: []string{"="}},
	{Path: ".env.local", Contains: []string{"="}},
	{Path: ".env.dev", Contains: []string{"="}},
	{Path: ".env.development", Contains: []string{"="}},
	{Path: ".env.stage", Contains: []string{"="}},
	{Path: ".env.staging", Contains: []string{"="}},
	{Path: ".env.test", Contains: []string{"="}},
	{Path: ".env.prod", Contains: []string{"="}},
	{Path: ".env.production", Contains: []string{"="}},
	{Path: ".env.backup", Contains: []string{"="}},
	{Path: ".env.bak", Contains: []string{"="}},
	{Path: ".env.old", Contains: []string{"="}},
	{Path: ".env.save", Contains: []string{"="}},
	{Path: ".env.example", Contains: []string{"="}},
	{Path: ".env.sample", Contains: []string{"="}},
	{Path: "env.js"},
	{Path: "env.json"},
	{Path: ".aws/credentials", Contains: []string{"aws_access_key_id", "[default]"}},
	{Path: ".aws/config", Contains: []string{"[default]", "[profile"}},
	{Path: ".ssh/id_rsa", Contains: []string{"-----begin"}},
	{Path: "id_rsa", Contains: []string{"-----begin"}},
	{Path: "id_dsa", Contains: []string{"-----begin"}},
	{Path: ".ssh/authorized_keys", Contains: []string{"ssh-rsa", "ssh-ed25519", "ecdsa-"}},
	{Path: ".npmrc", Contains: []string{"=", "registry"}},
	{Path: ".pypirc", Contains: []string{"[distutils]", "[pypi]"}},
	{Path: ".dockercfg"},
	{Path: ".docker/config.json", Contains: []string{"auths"}},
	{Path: ".bash_history"},
	{Path: ".zsh_history"},
	{Path: ".mysql_history"},
	{Path: ".psql_history"},
	{Path: ".htpasswd"},
	{Path: ".htaccess", Contains: []string{"rewrite", "authtype", "deny from", "require ", "options ", "php_value", "addtype", "<ifmodule"}},
	{Path: ".user.ini"},
	{Path: "php.ini", Contains: []string{"[php]", "extension", "memory_limit"}},
	{Path: ".DS_Store", Magic: []byte("\x00\x00\x00\x01Bud1")},

	// --- app config & backups of config ---
	{Path: "config.json"},
	{Path: "config.yml"},
	{Path: "config.yaml"},
	{Path: "config.php.bak", Contains: []string{"<?php"}},
	{Path: "config.php.old", Contains: []string{"<?php"}},
	{Path: "config.php.save", Contains: []string{"<?php"}},
	{Path: "config.php.txt", Contains: []string{"<?php"}},
	{Path: "config.inc.php.bak", Contains: []string{"<?php"}},
	{Path: "configuration.php.bak", Contains: []string{"<?php"}},
	{Path: "configuration.php.old", Contains: []string{"<?php"}},
	{Path: "wp-config.php.bak", Contains: []string{"<?php", "db_name"}},
	{Path: "wp-config.php.old", Contains: []string{"<?php", "db_name"}},
	{Path: "wp-config.php.orig", Contains: []string{"<?php", "db_name"}},
	{Path: "wp-config.php.save", Contains: []string{"<?php", "db_name"}},
	{Path: "wp-config.php.swp"},
	{Path: "wp-config.php.txt", Contains: []string{"<?php", "db_name"}},
	{Path: "wp-config.php~", Contains: []string{"<?php", "db_name"}},
	{Path: "wp-config.bak", Contains: []string{"<?php", "db_name"}},
	{Path: "wp-config.old", Contains: []string{"<?php", "db_name"}},
	{Path: "wp-config.txt", Contains: []string{"<?php", "db_name"}},
	{Path: "web.config", Contains: []string{"<configuration"}},
	{Path: "web.config.bak", Contains: []string{"<configuration"}},
	{Path: "appsettings.json"},
	{Path: "appsettings.Development.json"},
	{Path: "application.properties", Contains: []string{"="}},
	{Path: "application.yml"},
	{Path: "database.yml", Contains: []string{"adapter", "database"}},
	{Path: "config/database.yml", Contains: []string{"adapter", "database"}},
	{Path: "config/secrets.yml", Contains: []string{"secret"}},
	{Path: "settings.py", Contains: []string{"import", "secret_key", "installed_apps"}},
	{Path: "local_settings.py", Contains: []string{"import", "secret_key", "databases"}},
	{Path: "docker-compose.yml", Contains: []string{"services:", "version:"}},
	{Path: "docker-compose.yaml", Contains: []string{"services:", "version:"}},
	{Path: "Dockerfile", Contains: []string{"from "}},
	{Path: ".travis.yml"},
	{Path: ".gitlab-ci.yml"},
	{Path: "Jenkinsfile", Contains: []string{"pipeline", "node"}},
	{Path: ".circleci/config.yml"},
	{Path: "sftp-config.json", Contains: []string{"host", "user"}},
	{Path: ".vscode/sftp.json", Contains: []string{"host", "user"}},
	{Path: ".vscode/settings.json"},
	{Path: ".idea/workspace.xml", Contains: []string{"<project"}},
	{Path: ".ftpconfig"},
	{Path: ".remote-sync.json"},

	// --- dependency manifests ---
	{Path: "composer.json", Contains: []string{"{"}},
	{Path: "composer.lock", Contains: []string{"{"}},
	{Path: "package.json", Contains: []string{"{"}},
	{Path: "package-lock.json", Contains: []string{"{"}},
	{Path: "yarn.lock"},
	{Path: "Gemfile"},
	{Path: "Gemfile.lock"},
	{Path: "requirements.txt"},

	// --- debug / info / logs ---
	{Path: "phpinfo.php", Contains: []string{"phpinfo()", "php version"}},
	{Path: "info.php", Contains: []string{"phpinfo()", "php version"}},
	{Path: "test.php"},
	{Path: "server-status", Contains: []string{"apache server status"}},
	{Path: "server-info", Contains: []string{"apache server information"}},
	{Path: "debug.log"},
	{Path: "error_log"},
	{Path: "error.log"},
	{Path: "access.log"},
	{Path: "logs/error.log"},
	{Path: "logs/access.log"},
	{Path: "log/error.log"},
	{Path: "npm-debug.log"},
	{Path: "storage/logs/laravel.log"},
	{Path: "wp-content/debug.log"},
	{Path: "actuator/env", Contains: []string{"propertysources", "activeprofiles"}},
	{Path: "actuator/configprops", Contains: []string{"contexts", "beans"}},
	{Path: "actuator/mappings", Contains: []string{"contexts", "dispatcherservlet"}},
	{Path: "actuator/heapdump"},
	{Path: "swagger.json", Contains: []string{"swagger", "openapi"}},
	{Path: "openapi.json", Contains: []string{"openapi"}},
	{Path: "v2/api-docs", Contains: []string{"swagger"}},

	// --- directories (a 403 here usually still means "exists") ---
	{Path: "backup/", Contains: dirListing, Soft: true},
	{Path: "backups/", Contains: dirListing, Soft: true},
	{Path: "bak/", Contains: dirListing, Soft: true},
	{Path: "old/", Contains: dirListing, Soft: true},
	{Path: "db/", Contains: dirListing, Soft: true},
	{Path: "dump/", Contains: dirListing, Soft: true},
	{Path: "dumps/", Contains: dirListing, Soft: true},
	{Path: "sql/", Contains: dirListing, Soft: true},
	{Path: "admin/", Contains: dirListing, Soft: true},
	{Path: "phpmyadmin/", Contains: dirListing, Soft: true},
	{Path: ".idea/", Contains: dirListing, Soft: true},
	{Path: ".vscode/", Contains: dirListing, Soft: true},
	{Path: "wp-content/backup-db/", Contains: dirListing, Soft: true},
	{Path: "wp-content/backups/", Contains: dirListing, Soft: true},
	{Path: "wp-content/uploads/", Contains: dirListing, Soft: true},
}

var commonIndex = func() map[string]commonItem {
	m := make(map[string]commonItem, len(commonItems))
	for _, c := range commonItems {
		m[c.Path] = c
	}
	return m
}()

func commonPaths() []string {
	out := make([]string, 0, len(commonItems))
	for _, c := range commonItems {
		out = append(out, c.Path)
	}
	return out
}

func domainVariants(domain string) []string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.TrimSuffix(domain, "/")

	set := map[string]bool{domain: true}
	labels := strings.Split(domain, ".")
	if len(labels) > 0 {
		set[labels[0]] = true
	}
	if len(labels) >= 2 {
		set[strings.Join(labels[:len(labels)-1], ".")] = true
	}
	if len(labels) >= 3 {
		set[strings.Join(labels[:len(labels)-2], ".")] = true
	}

	normalized := map[string]bool{}
	for s := range set {
		normalized[s] = true
		normalized[strings.ReplaceAll(s, ".", "")] = true
		normalized[strings.ReplaceAll(s, ".", "-")] = true
		normalized[strings.ReplaceAll(s, ".", "_")] = true
	}

	out := make([]string, 0, len(normalized))
	for s := range normalized {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// buildCandidates returns relative paths (no leading slash). wordlist
// controls the domain-derived stem x extension combinations, common
// controls the fixed list of well-known exposed files.
func buildCandidates(domain string, extraWords, extraExts []string, wordlist, common bool) []string {
	paths := []string{}
	seen := map[string]bool{}
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}

	if common {
		for _, p := range commonPaths() {
			add(p)
		}
	}

	if wordlist {
		stems := dedupe(concat(domainVariants(domain), baseWords, extraWords))

		primary := domain
		if labels := strings.Split(domain, "."); len(labels) > 0 {
			primary = labels[0]
		}
		combos := []string{}
		seps := []string{"-", "_", "."}
		comboWords := []string{"backup", "old", "www", "htdocs", "db", "dump", "full", "site"}
		for _, w := range comboWords {
			for _, sep := range seps {
				combos = append(combos, w+sep+primary)
				combos = append(combos, primary+sep+w)
			}
		}
		stems = dedupe(concat(stems, combos))

		exts := dedupe(concat(allExts, extraExts))
		for _, s := range stems {
			for _, e := range exts {
				add(s + "." + e)
			}
		}
	}
	return paths
}

func concat(lists ...[]string) []string {
	out := []string{}
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

// ---------------------------------------------------------------------
// Targets: host + any number of base path levels
// ---------------------------------------------------------------------

// scope is one (scheme, host, base path) combination that gets fuzzed.
type scope struct {
	Scheme string
	Host   string // may include a port
	Base   string // always starts and ends with "/"
}

func (s scope) prefix() string { return s.Scheme + "://" + s.Host + s.Base }
func (s scope) label() string  { return s.Host + s.Base }

// splitTarget breaks "https://host:8443/a/b?x=1" into scheme, host and path.
func splitTarget(raw, defScheme string) (scheme, host, path string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	scheme = defScheme
	if i := strings.Index(raw, "://"); i > 0 {
		s := strings.ToLower(raw[:i])
		if s == "http" || s == "https" {
			scheme = s
		}
		raw = raw[i+3:]
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	host, path = raw, "/"
	if i := strings.Index(raw, "/"); i >= 0 {
		host, path = raw[:i], raw[i:]
	}
	if host == "" {
		return
	}
	return scheme, host, path, true
}

// normalizeBase makes a path start and end with "/", collapses "//", and
// drops a trailing file segment (/app/index.php -> /app/).
func normalizeBase(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		cut := strings.LastIndex(p, "/") + 1
		if strings.Contains(p[cut:], ".") {
			p = p[:cut]
		} else {
			p += "/"
		}
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	return p
}

// walkBases expands /a/b/ into /, /a/, /a/b/.
func walkBases(p string) []string {
	out := []string{"/"}
	cur := "/"
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		if seg == "" {
			continue
		}
		cur += seg + "/"
		out = append(out, cur)
	}
	return out
}

// scopesFor turns one raw target into the list of scopes to scan.
//   - a path inside the target ("example.com/app/") is used as a base
//   - -p / -paths-file add more bases
//   - with neither, the root "/" is used
//   - -walk also scans every parent level of each base
func scopesFor(raw, defScheme string, extraBases []string, walk bool) (hostname string, scopes []scope, ok bool) {
	scheme, host, path, good := splitTarget(raw, defScheme)
	if !good {
		return
	}
	var bases []string
	tp := normalizeBase(path)
	if tp != "/" || len(extraBases) == 0 {
		bases = append(bases, tp)
	}
	for _, e := range extraBases {
		bases = append(bases, normalizeBase(e))
	}
	if walk {
		var expanded []string
		for _, b := range bases {
			expanded = append(expanded, walkBases(b)...)
		}
		bases = expanded
	}
	for _, b := range dedupe(bases) {
		scopes = append(scopes, scope{Scheme: scheme, Host: host, Base: b})
	}
	hostname = host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	return hostname, scopes, true
}

// ---------------------------------------------------------------------
// Status code filter (-mc)
// ---------------------------------------------------------------------

type matcher struct {
	codes   map[int]bool
	classes map[int]bool // 2 => 2xx, 3 => 3xx ...
	label   string
}

func parseMatch(s string) (*matcher, error) {
	m := &matcher{codes: map[int]bool{}, classes: map[int]bool{}}
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		// default: everything BackupHawk has always reported
		m.codes[200], m.codes[206], m.codes[401], m.codes[403] = true, true, true, true
		m.classes[3] = true
		m.label = "200,206,3xx,401,403 (default)"
		return m, nil
	}
	var parts []string
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if len(tok) == 3 && strings.HasSuffix(tok, "xx") && tok[0] >= '1' && tok[0] <= '5' {
			m.classes[int(tok[0]-'0')] = true
		} else {
			n, err := strconv.Atoi(tok)
			if err != nil || n < 100 || n > 599 {
				return nil, fmt.Errorf("invalid status code %q (use e.g. 200,403 or 3xx)", tok)
			}
			m.codes[n] = true
		}
		parts = append(parts, tok)
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("-mc is empty")
	}
	m.label = strings.Join(parts, ",")
	return m, nil
}

func (m *matcher) ok(status int) bool {
	return m.codes[status] || m.classes[status/100]
}

// ---------------------------------------------------------------------
// File-type verification
//
// A 200 response isn't proof a file is real — plenty of servers return
// 200 with an HTML error/landing page for anything, or a tiny empty
// placeholder. Once we see a 200/206, we double-check that what came
// back actually looks like the file the extension claims to be, by
// checking the response's Content-Type header AND the raw magic bytes
// at the start of the body against known file signatures.
// ---------------------------------------------------------------------

// magicSignatures maps a file extension to the possible byte sequences
// its content should start with. Extensions not listed here have no
// reliable fixed-offset magic number (plain text formats), so they're
// verified only via the HTML/content-type heuristics below.
var magicSignatures = map[string][][]byte{
	"zip":        {{0x50, 0x4B, 0x03, 0x04}, {0x50, 0x4B, 0x05, 0x06}, {0x50, 0x4B, 0x07, 0x08}},
	"sql.zip":    {{0x50, 0x4B, 0x03, 0x04}, {0x50, 0x4B, 0x05, 0x06}, {0x50, 0x4B, 0x07, 0x08}},
	"rar":        {{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07}},
	"sql.rar":    {{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07}},
	"7z":         {{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}},
	"7ze":        {{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}},
	"sql.7z":     {{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}},
	"gz":         {{0x1F, 0x8B}},
	"tgz":        {{0x1F, 0x8B}},
	"tar.gz":     {{0x1F, 0x8B}},
	"sql.gz":     {{0x1F, 0x8B}},
	"sql.tar.gz": {{0x1F, 0x8B}},
	"bz2":        {{0x42, 0x5A, 0x68}},
	"tbz2":       {{0x42, 0x5A, 0x68}},
	"tar.bz2":    {{0x42, 0x5A, 0x68}},
	"sql.bz2":    {{0x42, 0x5A, 0x68}},
	"xz":         {{0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}},
	"tar.xz":     {{0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}},
	"sql.xz":     {{0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}},
	"zst":        {{0x28, 0xB5, 0x2F, 0xFD}},
	"tar.zst":    {{0x28, 0xB5, 0x2F, 0xFD}},
	"sqlite":     {{0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00}},
	"sqlite3":    {{0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00}},
	"mdb":        {{0x00, 0x01, 0x00, 0x00, 0x53, 0x74, 0x61, 0x6E, 0x64, 0x61, 0x72, 0x64, 0x20}},
	"pdf":        {{0x25, 0x50, 0x44, 0x46}},
}

// contentTypeHints maps an extension to Content-Type substrings that are
// plausible for it. Used as a soft signal, not a hard requirement, since
// misconfigured servers frequently send the wrong Content-Type for
// perfectly real files.
var contentTypeHints = map[string][]string{
	"zip": {"zip", "octet-stream"}, "rar": {"rar", "octet-stream"},
	"7z": {"7z", "octet-stream"}, "7ze": {"7z", "octet-stream"},
	"gz": {"gzip", "octet-stream"}, "tgz": {"gzip", "octet-stream"}, "tar.gz": {"gzip", "octet-stream"}, "sql.gz": {"gzip", "octet-stream"},
	"bz2": {"bzip2", "octet-stream"}, "tbz2": {"bzip2", "octet-stream"}, "tar.bz2": {"bzip2", "octet-stream"},
	"xz": {"octet-stream"}, "tar.xz": {"octet-stream"}, "zst": {"octet-stream"},
	"sql": {"sql", "text", "octet-stream"}, "sqlite": {"octet-stream"}, "sqlite3": {"octet-stream"},
	"db": {"octet-stream"}, "mdb": {"octet-stream"},
	"json": {"json", "text"}, "xml": {"xml", "text"}, "yml": {"yaml", "text"}, "yaml": {"yaml", "text"},
	"csv": {"csv", "text"}, "txt": {"text"}, "log": {"text", "octet-stream"},
	"pdf": {"pdf"},
}

// multiPartExts lists extensions containing a dot (e.g. "tar.gz") so
// extMatchFromPath can prefer the longer, more specific match over the
// shorter one (e.g. prefer "tar.gz" over just "gz").
var multiPartExts = []string{
	"sql.tar.gz", "tar.gz", "sql.gz", "sql.zip", "sql.bz2", "sql.xz", "sql.7z",
	"sql.rar", "tar.bz2", "tar.xz", "tar.zst",
}

// extMatchFromPath returns the best-matching known extension suffix of a
// candidate path, checking multi-part extensions first.
func extMatchFromPath(path string) string {
	for _, e := range multiPartExts {
		if strings.HasSuffix(path, "."+e) {
			return e
		}
	}
	idx := strings.LastIndex(path, ".")
	if idx == -1 {
		return ""
	}
	return path[idx+1:]
}

// looksLikeHTML sniffs the first bytes of a body for common HTML/text
// error-page openers, which is a strong signal the "hit" is actually a
// generic error/landing page rather than the real file.
func looksLikeHTML(head []byte) bool {
	h := strings.ToLower(strings.TrimSpace(string(head)))
	prefixes := []string{"<!doctype html", "<html", "<head", "<?xml version", "<body"}
	for _, p := range prefixes {
		if strings.HasPrefix(h, p) {
			return true
		}
	}
	return false
}

func verifyCommon(item commonItem, head []byte) (verdict, reason string) {
	h := strings.ToLower(string(head))
	trimmed := strings.TrimSpace(h)
	matched := false
	if len(item.Magic) > 0 && len(head) >= len(item.Magic) && bytesEqual(head[:len(item.Magic)], item.Magic) {
		matched = true
	}
	for _, p := range item.Prefixes {
		if strings.HasPrefix(trimmed, p) {
			matched = true
		}
	}
	for _, c := range item.Contains {
		if strings.Contains(h, c) {
			matched = true
		}
	}
	if matched {
		return "CONFIRMED", fmt.Sprintf("content matches what %s should contain", item.Path)
	}
	if item.Soft {
		return "UNKNOWN", "directory exists but no directory listing detected"
	}
	return "SUSPICIOUS", fmt.Sprintf("body doesn't look like a real %s", item.Path)
}

// verifyHit cross-checks a 200/206 response's Content-Type header and raw
// body bytes against what the file extension claims to be, and returns a
// verdict of CONFIRMED, SUSPICIOUS, or UNKNOWN plus a short reason.
func verifyHit(path, contentType string, head []byte, size int64, headOnly bool) (verdict, reason string) {
	ext := extMatchFromPath(path)
	ct := strings.ToLower(contentType)

	// HEAD requests carry no body, so only the headers can be judged.
	if headOnly {
		if strings.Contains(ct, "text/html") && !strings.HasSuffix(path, "/") {
			return "SUSPICIOUS", "content-type is text/html"
		}
		return "UNKNOWN", "HEAD request: body not inspected (use -method GET to verify)"
	}

	if size == 0 {
		return "SUSPICIOUS", "empty response body"
	}

	if item, ok := commonIndex[path]; ok && item.hasCheck() {
		return verifyCommon(item, head)
	}

	if looksLikeHTML(head) {
		return "SUSPICIOUS", "body looks like an HTML page, not a file"
	}
	if strings.Contains(ct, "text/html") {
		return "SUSPICIOUS", "content-type is text/html"
	}

	if sigs, ok := magicSignatures[ext]; ok {
		for _, sig := range sigs {
			if len(head) >= len(sig) && bytesEqual(head[:len(sig)], sig) {
				verdict = "CONFIRMED"
				reason = fmt.Sprintf("magic bytes match .%s signature", ext)
				return
			}
		}
		return "SUSPICIOUS", fmt.Sprintf("magic bytes do NOT match expected .%s signature", ext)
	}

	if hints, ok := contentTypeHints[ext]; ok && ct != "" {
		for _, hint := range hints {
			if strings.Contains(ct, hint) {
				return "CONFIRMED", fmt.Sprintf("content-type %q consistent with .%s", contentType, ext)
			}
		}
		return "SUSPICIOUS", fmt.Sprintf("content-type %q unexpected for .%s", contentType, ext)
	}

	// No known signature or content-type hint for this extension (e.g.
	// .conf, .ini, .cfg, .bak, .old...) and it didn't look like HTML —
	// treat as plausible but unverified rather than confirmed.
	return "UNKNOWN", "no signature/content-type reference available for this extension"
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------
// Probing
// ---------------------------------------------------------------------

type result struct {
	URL           string
	Status        int
	ContentLength int64
	ContentType   string
	Note          string
	Verdict       string // CONFIRMED / SUSPICIOUS / UNKNOWN, only set for 200/206
	VerdictReason string
}

// baseline is how a host answers for a path that certainly doesn't exist.
// Anything that looks exactly like it (same status + same size) is noise.
type baseline struct {
	status int
	size   int64
}

type prober struct {
	client     *http.Client
	method     string
	baselines  map[string][]baseline // key: scope prefix
	baselineMu sync.Mutex
}

func newProber(method string, timeout time.Duration, insecure bool) *prober {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: insecure},
		MaxIdleConnsPerHost: 50,
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &prober{
		client:    client,
		method:    method,
		baselines: map[string][]baseline{},
	}
}

func (p *prober) newRequest(u string) (*http.Request, error) {
	req, err := http.NewRequest(p.method, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "BackupHawk/1.1 (+authorized-security-testing)")
	return req, nil
}

// calibrate requests a couple of paths that can't exist (a normal file
// name and a dotfile) under the given scope and remembers how the server
// answers, so wildcard 200s / blanket 403s / catch-all redirects can be
// filtered out later.
func (p *prober) calibrate(sc scope) {
	tag := time.Now().UnixNano()
	junk := []string{
		fmt.Sprintf("__backuphawk_calibration_%d.zip", tag),
		fmt.Sprintf(".__backuphawk_calibration_%d", tag),
	}
	var bs []baseline
	for _, j := range junk {
		req, err := p.newRequest(sc.prefix() + j)
		if err != nil {
			continue
		}
		resp, err := p.client.Do(req)
		if err != nil {
			continue
		}
		n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 5<<20))
		if p.method == "HEAD" {
			n = resp.ContentLength
		}
		resp.Body.Close()
		bs = append(bs, baseline{status: resp.StatusCode, size: n})
	}
	p.baselineMu.Lock()
	p.baselines[sc.prefix()] = bs
	p.baselineMu.Unlock()
}

func (p *prober) probe(sc scope, name string) (*result, error) {
	u := sc.prefix() + name
	req, err := p.newRequest(u)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	headOnly := p.method == "HEAD"

	// Capture the first 512 bytes for magic-byte sniffing, then drain the
	// rest (capped) so we still get an accurate total size.
	var head []byte
	var n int64
	if headOnly {
		n = resp.ContentLength
	} else {
		buf := make([]byte, 512)
		hn, _ := io.ReadFull(resp.Body, buf)
		if hn < 0 {
			hn = 0
		}
		head = buf[:hn]
		restN, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 5<<20))
		n = int64(hn) + restN
	}

	note := ""
	p.baselineMu.Lock()
	bs := p.baselines[sc.prefix()]
	p.baselineMu.Unlock()
	for _, b := range bs {
		if resp.StatusCode == b.status && n == b.size {
			note = "wildcard"
			break
		}
	}

	r := &result{
		URL:           u,
		Status:        resp.StatusCode,
		ContentLength: n,
		ContentType:   resp.Header.Get("Content-Type"),
		Note:          note,
	}

	if (resp.StatusCode == 200 || resp.StatusCode == 206) && note == "" {
		r.Verdict, r.VerdictReason = verifyHit(name, r.ContentType, head, n, headOnly)
	}

	return r, nil
}

func isInteresting(r *result, m *matcher) bool {
	if r.Note != "" {
		return false
	}
	return m.ok(r.Status)
}

// ---------------------------------------------------------------------
// Live dashboard UI
// ---------------------------------------------------------------------

const logoArt = `
██████╗  █████╗  ██████╗██╗  ██╗██╗   ██╗██████╗ ██╗  ██╗ █████╗ ██╗    ██╗██╗  ██╗
██╔══██╗██╔══██╗██╔════╝██║ ██╔╝██║   ██║██╔══██╗██║  ██║██╔══██╗██║    ██║██║ ██╔╝
██████╔╝███████║██║     █████╔╝ ██║   ██║██████╔╝███████║███████║██║ █╗ ██║█████╔╝
██╔══██╗██╔══██║██║     ██╔═██╗ ██║   ██║██╔═══╝ ██╔══██║██╔══██║██║███╗██║██╔═██╗
██████╔╝██║  ██║╚██████╗██║  ██╗╚██████╔╝██║     ██║  ██║██║  ██║╚███╔███╔╝██║  ██╗
╚═════╝ ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝
                     ⢀⣠⣴⣶⣶⣦⣄⡀        find what got left behind
                   ⣠⣾⣿⡿⠛⠉⠉⠛⢿⣿⣷⣄       per-domain content discovery fuzzer
                  ⣼⣿⡟⠀⠀⢀⣤⣄⠀⠀⢻⣿⣧
                  ⣿⣿⠁⠀⠀⠾⠿⠿⠀⠀⠈⣿⣿
                  ⢿⣿⡄⠀⠀⠀⠀⠀⠀⠀⢠⣿⡿
                   ⠻⣿⣶⣤⣤⣤⣤⣤⣶⣿⠟
`

const barWidth = 50

type uiState struct {
	mu        sync.Mutex
	total     int64
	done      int64
	hits      int64
	errors    int64
	domain    string
	outName   string
	matchInfo string
	startedAt time.Time
	logLines  []string // fixed capacity ring buffer, newest last
}

func newUI(logCapacity int, outName, matchInfo string) *uiState {
	return &uiState{
		logLines:  make([]string, 0, logCapacity),
		startedAt: time.Now(),
		outName:   outName,
		matchInfo: matchInfo,
	}
}

// All uiState methods are nil-safe so the scanner can run without a dashboard.

func (u *uiState) setDomain(d string, total int64) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.domain = d
	u.total = total
	atomic.StoreInt64(&u.done, 0)
}

func (u *uiState) addLog(line string) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.logLines = append(u.logLines, line)
	if len(u.logLines) > 10 {
		u.logLines = u.logLines[len(u.logLines)-10:]
	}
}

func (u *uiState) incDone() {
	if u != nil {
		atomic.AddInt64(&u.done, 1)
	}
}

func (u *uiState) incHits() {
	if u != nil {
		atomic.AddInt64(&u.hits, 1)
	}
}

func (u *uiState) incErrors() {
	if u != nil {
		atomic.AddInt64(&u.errors, 1)
	}
}

// render draws the fixed logo + progress bar + counters, then the
// scrolling 10-line log, repainting in place using ANSI cursor control.
func (u *uiState) render(first bool) {
	u.mu.Lock()
	domain := u.domain
	total := u.total
	done := atomic.LoadInt64(&u.done)
	hits := atomic.LoadInt64(&u.hits)
	errs := atomic.LoadInt64(&u.errors)
	elapsed := time.Since(u.startedAt).Round(time.Second)
	outName := u.outName
	matchInfo := u.matchInfo
	logCopy := make([]string, len(u.logLines))
	copy(logCopy, u.logLines)
	u.mu.Unlock()

	var b strings.Builder

	if first {
		b.WriteString("\033[2J") // clear whole screen once
	}
	b.WriteString("\033[H") // move cursor home

	b.WriteString("\033[36m")
	b.WriteString(logoArt)
	b.WriteString("\033[0m\n")

	pct := 0.0
	if total > 0 {
		pct = float64(done) / float64(total) * 100
	}
	filled := int(float64(barWidth) * pct / 100)
	if filled > barWidth {
		filled = barWidth
	}
	bar := "\033[32m" + strings.Repeat("█", filled) + "\033[90m" + strings.Repeat("░", barWidth-filled) + "\033[0m"

	fmt.Fprintf(&b, " Target : \033[1m%-50s\033[0m\033[K\n", domain)
	fmt.Fprintf(&b, " Show   : %s   Output: %s\033[K\n", matchInfo, outName)
	fmt.Fprintf(&b, " Progress [%s] %6.2f%%  (%d/%d)\033[K\n", bar, pct, done, total)
	fmt.Fprintf(&b, " \033[32mHits: %-6d\033[0m \033[31mErrors: %-6d\033[0m Elapsed: %-10s\n", hits, errs, elapsed)
	b.WriteString("\033[2K \033[1mRecent activity\033[0m\n")
	b.WriteString(" " + strings.Repeat("─", 78) + "\n")

	for i := 0; i < 10; i++ {
		b.WriteString("\033[2K") // clear the line before writing (prevents leftover chars)
		if i < len(logCopy) {
			line := logCopy[i]
			if len(line) > 140 {
				line = line[:140] + "\033[0m"
			}
			fmt.Fprintf(&b, " %s\n", line)
		} else {
			b.WriteString("\n")
		}
	}

	fmt.Print(b.String())
}

func (u *uiState) startRenderLoop(stop <-chan struct{}, finished chan<- struct{}) {
	first := true
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			u.render(first)
			first = false
		case <-stop:
			u.render(false)
			close(finished)
			return
		}
	}
}

// ---------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------

var totalHits int64

func randomOutName() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("bh_out_%d.txt", time.Now().UnixNano())
	}
	return "bh_out_" + hex.EncodeToString(b) + ".txt"
}

// createAutoOut creates bh_out_<random>.txt, never overwriting an existing file.
func createAutoOut() (*os.File, string, error) {
	var lastErr error
	for i := 0; i < 10; i++ {
		name := randomOutName()
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err == nil {
			return f, name, nil
		}
		lastErr = err
	}
	return nil, "", lastErr
}

func fuzzScope(sc scope, paths []string, p *prober, m *matcher, concurrency int, delay time.Duration, out *os.File, outMu *sync.Mutex, ui *uiState) {
	p.calibrate(sc)
	ui.setDomain(sc.label(), int64(len(paths)))
	if ui != nil {
		ui.addLog(fmt.Sprintf("[*] calibrated baseline for %s", sc.prefix()))
	} else {
		fmt.Fprintf(os.Stderr, "[%s] %d candidate paths\n", sc.prefix(), len(paths))
	}

	jobs := make(chan string, concurrency*2)
	var wg sync.WaitGroup

	worker := func() {
		defer wg.Done()
		for path := range jobs {
			r, err := p.probe(sc, path)
			ui.incDone()
			if err != nil {
				ui.incErrors()
			} else if isInteresting(r, m) {
				ui.incHits()
				atomic.AddInt64(&totalHits, 1)
				line := fmt.Sprintf("[%d] %-70s size=%d ct=%s", r.Status, r.URL, r.ContentLength, r.ContentType)
				if r.Verdict != "" {
					line += fmt.Sprintf(" verdict=%s (%s)", r.Verdict, r.VerdictReason)
				}
				if ui != nil {
					color := "\033[32m" // green = confirmed / non-200 hit
					if r.Verdict == "SUSPICIOUS" {
						color = "\033[33m" // yellow = 200 but looks fake
					}
					ui.addLog(color + line + "\033[0m")
				} else {
					fmt.Println(line)
				}
				if out != nil {
					outMu.Lock()
					fmt.Fprintln(out, line)
					outMu.Unlock()
				}
			} else {
				ui.addLog(fmt.Sprintf("[%d] %s", r.Status, r.URL))
			}
			if delay > 0 {
				time.Sleep(delay)
			}
		}
	}

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go worker()
	}
	for _, path := range paths {
		jobs <- path
	}
	close(jobs)
	wg.Wait()
}

func main() {
	var (
		domain      = flag.String("d", "", "target: domain or URL, may include a path (example.com, https://example.com/app/)")
		listFile    = flag.String("l", "", "file with one target per line (domains or URLs with paths)")
		outFile     = flag.String("o", "", "write hits to this file (default: bh_out_<random>.txt)")
		basePaths   = flag.String("p", "", "extra base paths to scan, comma separated (e.g. /admin/,/backup/,/app/v1/)")
		pathsFile   = flag.String("paths-file", "", "file with one base path per line")
		walk        = flag.Bool("walk", false, "also scan every parent level of each base path (/a/b/ -> /, /a/, /a/b/)")
		matchCodes  = flag.String("mc", "", "only show these status codes, e.g. 200 | 403 | 200,403 | 3xx (default: 200,206,3xx,401,403)")
		noCommon    = flag.Bool("no-common", false, "don't probe the built-in common files (.git, .env, ...)")
		commonOnly  = flag.Bool("common-only", false, "only probe the built-in common files, skip the domain wordlist")
		concurrency = flag.Int("c", 25, "concurrent requests per scope")
		scheme      = flag.String("scheme", "https", "http or https (used when the target has no scheme)")
		method      = flag.String("method", "GET", "HTTP method (GET or HEAD recommended)")
		timeoutSec  = flag.Int("timeout", 8, "per-request timeout in seconds")
		delayMs     = flag.Int("delay", 0, "delay between requests per worker, in ms")
		insecureTLS = flag.Bool("insecure", true, "skip TLS certificate verification")
		extWordsF   = flag.String("words-file", "", "extra file of stem words to append")
		extExtF     = flag.String("ext-file", "", "extra file of extensions to append")
		dryRun      = flag.Bool("dry-run", false, "print the generated wordlist and exit (no requests, no dashboard)")
		noUI        = flag.Bool("no-ui", false, "disable the live dashboard, print plain lines instead")
	)
	flag.Parse()

	if *domain == "" && *listFile == "" {
		fmt.Fprintln(os.Stderr, "usage: backuphawk -d example.com   OR   backuphawk -l domains.txt")
		flag.PrintDefaults()
		os.Exit(1)
	}
	if *method != "GET" && *method != "HEAD" {
		fmt.Fprintln(os.Stderr, "method must be GET or HEAD")
		os.Exit(1)
	}
	if *scheme != "http" && *scheme != "https" {
		fmt.Fprintln(os.Stderr, "scheme must be http or https")
		os.Exit(1)
	}
	if *noCommon && *commonOnly {
		fmt.Fprintln(os.Stderr, "-no-common and -common-only can't be used together")
		os.Exit(1)
	}
	if *concurrency < 1 {
		*concurrency = 1
	}

	m, err := parseMatch(*matchCodes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "-mc: %v\n", err)
		os.Exit(1)
	}

	var targets []string
	if *domain != "" {
		targets = append(targets, *domain)
	}
	if *listFile != "" {
		lines, err := readLines(*listFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read -l file: %v\n", err)
			os.Exit(1)
		}
		targets = append(targets, lines...)
	}

	var extraBases []string
	for _, b := range strings.Split(*basePaths, ",") {
		if b = strings.TrimSpace(b); b != "" {
			extraBases = append(extraBases, b)
		}
	}
	if *pathsFile != "" {
		lines, err := readLines(*pathsFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read -paths-file: %v\n", err)
			os.Exit(1)
		}
		extraBases = append(extraBases, lines...)
	}

	var extraWords, extraExts []string
	if *extWordsF != "" {
		w, err := readLines(*extWordsF)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read -words-file: %v\n", err)
			os.Exit(1)
		}
		extraWords = w
	}
	if *extExtF != "" {
		e, err := readLines(*extExtF)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read -ext-file: %v\n", err)
			os.Exit(1)
		}
		extraExts = e
	}

	useWordlist := !*commonOnly
	useCommon := !*noCommon

	if *dryRun {
		for _, t := range targets {
			hostname, scopes, ok := scopesFor(t, *scheme, extraBases, *walk)
			if !ok {
				continue
			}
			paths := buildCandidates(hostname, extraWords, extraExts, useWordlist, useCommon)
			for _, sc := range scopes {
				for _, path := range paths {
					fmt.Println(sc.prefix() + path)
				}
			}
		}
		return
	}

	// Output file: -o if given, otherwise bh_out_<random>.txt
	var out *os.File
	var outName string
	var outMu sync.Mutex
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to create -o file: %v\n", err)
			os.Exit(1)
		}
		out, outName = f, *outFile
	} else {
		f, name, err := createAutoOut()
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to create output file: %v\n", err)
			os.Exit(1)
		}
		out, outName = f, name
	}
	defer out.Close()

	p := newProber(*method, time.Duration(*timeoutSec)*time.Second, *insecureTLS)
	delay := time.Duration(*delayMs) * time.Millisecond

	var ui *uiState
	var stop chan struct{}
	var finished chan struct{}
	if *noUI {
		fmt.Fprintf(os.Stderr, "[*] showing: %s | saving hits to: %s\n", m.label, outName)
	} else {
		ui = newUI(10, outName, m.label)
		stop = make(chan struct{})
		finished = make(chan struct{})
		go ui.startRenderLoop(stop, finished)
	}

	for _, t := range targets {
		hostname, scopes, ok := scopesFor(t, *scheme, extraBases, *walk)
		if !ok {
			continue
		}
		paths := buildCandidates(hostname, extraWords, extraExts, useWordlist, useCommon)
		for _, sc := range scopes {
			fuzzScope(sc, paths, p, m, *concurrency, delay, out, &outMu, ui)
		}
	}

	if ui != nil {
		close(stop)
		<-finished
	}
	fmt.Printf("\n\033[1mDone.\033[0m %d hit(s) saved to %s\n", atomic.LoadInt64(&totalHits), outName)
}
