# BackupHawk

```
██████╗  █████╗  ██████╗██╗  ██╗██╗   ██╗██████╗ ██╗  ██╗ █████╗ ██╗    ██╗██╗  ██╗
██╔══██╗██╔══██╗██╔════╝██║ ██╔╝██║   ██║██╔══██╗██║  ██║██╔══██╗██║    ██║██║ ██╔╝
██████╔╝███████║██║     █████╔╝ ██║   ██║██████╔╝███████║███████║██║ █╗ ██║█████╔╝
██╔══██╗██╔══██║██║     ██╔═██╗ ██║   ██║██╔═══╝ ██╔══██║██╔══██║██║███╗██║██╔═██╗
██████╔╝██║  ██║╚██████╗██║  ██╗╚██████╔╝██║     ██║  ██║██║  ██║╚███╔███╔╝██║  ██╗
╚═════╝ ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝
```

**find what got left behind.**

BackupHawk is a Go-based, per-domain content discovery fuzzer. Instead of throwing a
generic wordlist at every target, it **derives candidate filenames from the domain
name itself** — `example.com`, `example`, `example-com`, `www.example` — and combines
them with a curated list of extensions that commonly show up in accidental backups,
archives, database dumps, and config leaks (`.tar.gz`, `.sql`, `.zip`, `.cfg`, `.ini`,
`.7z`, `.rar`, `htdocs.zip`, and dozens more).

It ships with a live terminal dashboard: a fixed logo, a fixed progress bar with a
results counter, and a scrolling 10-line activity log underneath — all pinned in
place while it runs.

> ⚠️ **Authorized use only.** BackupHawk sends real HTTP requests to real hosts.
> Only run it against domains you own or are explicitly authorized to test
> (e.g. in-scope bug bounty targets). You are responsible for how you use this tool.

---

## What it does

1. **Generates a smart, per-domain wordlist.** For a target like `example.com` it
   builds stems such as:
   - the raw domain (`example.com`), the root label (`example`), normalized
     variants (`example-com`, `example_com`)
   - generic web/backup terms (`www`, `htdocs`, `public_html`, `staging`, `dump`, `wp`, `admin`, ...)
   - creative combos (`backup-example`, `example-old`, `db.example`, `htdocs_example`, ...)
   - and pairs every stem with dozens of extensions across four categories:
     archives (`tar.gz`, `zip`, `rar`, `7z`, `tgz`, ...), database dumps
     (`sql`, `sqlite`, `mdb`, `db`, ...), configs (`env`, `yaml`, `ini`, `toml`, ...),
     and misc backup suffixes (`bak`, `old`, `orig`, `swp`, ...).
   - plus a built-in list of **common exposed files and directories**, probed as-is:
     `.git/HEAD`, `.git/config`, `.git/`, `.env` (and `.env.*` variants), `.svn/`,
     `.DS_Store`, `.htpasswd`, `wp-config.php.bak`, `phpinfo.php`, `docker-compose.yml`,
     `.aws/credentials`, `sftp-config.json`, Spring `actuator/*`, `backup/`, `db/`, and more.
     Many are content-verified (e.g. `.git/HEAD` must start with `ref:`).
   - By default this produces **~9,700 candidate URLs per scope** (~140 are the common
     files; use `-common-only` for a fast pass).
2. **Scans any path level, not just the root.** Pass a URL with a path
   (`https://example.com/app/v2/`), add base paths with `-p` / `-paths-file`, and/or use
   `-walk` to scan every parent level (`/`, `/app/`, `/app/v2/`). Each level is calibrated
   separately.
3. **Probes them concurrently** over HTTP or HTTPS with a configurable worker pool.
4. **Calibrates a wildcard baseline** per host *and path level* before fuzzing — many
   sites answer every unknown path with the same 200 "not found" page, a blanket 403, or
   a catch-all redirect. Responses identical to that baseline (same status + size) are
   dropped automatically instead of flooding you with false positives.
5. **Flags anything interesting**: `200`/`206` (found), `3xx` (redirects, often means the
   path exists), `401`/`403` (exists but access-controlled). Use `-mc` to show only the
   codes you care about (`-mc 200`, `-mc 403`, `-mc 200,403`).
6. **Verifies every 200/206 hit before trusting it.** A `200` isn't proof of
   anything — plenty of servers return `200` with an HTML error page or an
   empty placeholder for any path. For every 200/206, BackupHawk:
   - reads the response's `Content-Type` header and the first bytes of the body
   - checks the body's **magic bytes** against the real file signature for
     that extension (e.g. a `.zip` must start with `PK\x03\x04`, a `.gz` must
     start with `\x1f\x8b`, `.sqlite` must start with `SQLite format 3`, etc.)
   - checks whether the body actually looks like an HTML page instead of a file
   - flags empty bodies
   - and produces one of three verdicts:
     - **CONFIRMED** — magic bytes or content-type genuinely match the extension
     - **SUSPICIOUS** — got a 200, but the body looks like HTML/an error page, is
       empty, or the magic bytes don't match what the extension claims to be
     - **UNKNOWN** — extension has no reliable magic number (e.g. `.conf`, `.ini`,
       `.bak`) and nothing looked like HTML, so it's plausible but unverified
   - Confirmed hits print in green, suspicious ones in yellow, so you can tell
     at a glance which hits are worth downloading and which are noise.
7. **Renders a live dashboard** while it works, and **always saves hits to a file**:
   `-o name.txt` if you give one, otherwise `bh_out_<random>.txt` in the current directory.

---

## Installation

### Requirements
- [Go](https://go.dev/dl/) 1.21 or newer
- A terminal that supports ANSI escape codes (any modern Linux/macOS terminal, or
  Windows Terminal / WSL on Windows)

### Clone and build

```bash
git clone https://github.com/0xSzit/BackupHawk.git
cd BackupHawk
go build -o backuphawk backuphawk.go
```

This produces a single `backuphawk` binary in the current directory. Optionally
move it onto your `$PATH`:

```bash
sudo mv backuphawk /usr/local/bin/
```

### Or run it directly without building

```bash
go run backuphawk.go -d example.com
```

---

## Usage

### Basic scan of a single domain

```bash
./backuphawk -d example.com
```

### Scan a list of domains from a file (one per line)

```bash
./backuphawk -l domains.txt -o hits.txt
```

Entries can be plain domains or URLs with paths (`https://example.com/app/`).

If `-o` is omitted, hits are saved to `bh_out_<random>.txt` (e.g. `bh_out_3fa91c2e.txt`); the name is shown on the dashboard and printed when the run finishes.

### Scan a specific path level (and optionally all its parents)

```
./backuphawk -d https://example.com/app/v2/            # just /app/v2/
./backuphawk -d https://example.com/app/v2/ -walk      # /, /app/, /app/v2/
./backuphawk -d example.com -p /admin/,/backup/,/api/v1/
./backuphawk -d example.com -paths-file bases.txt -walk
```

### Show only certain status codes

```
./backuphawk -d example.com -mc 200          # only 200s
./backuphawk -d example.com -mc 403          # only 403s
./backuphawk -d example.com -mc 200,403      # both
./backuphawk -d example.com -mc 3xx,401      # classes work too
```

### Only the common files (.git, .env, ...) — fast

```
./backuphawk -d example.com -common-only -walk -mc 200,403
./backuphawk -d example.com -no-common       # wordlist only, skip the common files
```

### Preview the generated wordlist without sending any requests

```bash
./backuphawk -d example.com -dry-run
```

### Tune concurrency, rate, and scheme

```bash
./backuphawk -d example.com -c 40 -delay 50 -scheme https -timeout 10
```

### Use HEAD requests instead of GET (lighter, faster)

```bash
./backuphawk -d example.com -method HEAD
```

### Extend the wordlist with your own stems / extensions

```bash
./backuphawk -d example.com -words-file extra_words.txt -ext-file extra_ext.txt
```

### Disable the dashboard (plain scrolling output, good for CI/logs)

```bash
./backuphawk -d example.com -no-ui
```

### All flags

| Flag | Default | Description |
|------|---------|-------------|
| `-d` | — | Single target: domain or URL, may include a path (`example.com/app/`) |
| `-l` | — | File with one target per line (domains or URLs with paths) |
| `-o` | `bh_out_<random>.txt` | File to write hits to (random name if omitted) |
| `-p` | — | Extra base paths, comma separated (`/admin/,/backup/`) |
| `-paths-file` | — | File with one base path per line |
| `-walk` | `false` | Also scan every parent level of each base path |
| `-mc` | `200,206,3xx,401,403` | Only show these status codes (`200`, `403`, `200,403`, `3xx`) |
| `-no-common` | `false` | Skip the built-in common files list |
| `-common-only` | `false` | Only probe the common files list, skip the domain wordlist |
| `-c` | `25` | Concurrent requests per scope |
| `-scheme` | `https` | `http` or `https` (used when the target has no scheme) |
| `-method` | `GET` | `GET` or `HEAD` |
| `-timeout` | `8` | Per-request timeout, in seconds |
| `-delay` | `0` | Delay between requests per worker, in ms (politeness / rate limit) |
| `-insecure` | `true` | Skip TLS certificate verification |
| `-words-file` | — | Extra file of stem words to append to the generated wordlist |
| `-ext-file` | — | Extra file of extensions to append to the generated wordlist |
| `-dry-run` | `false` | Print the generated wordlist and exit — no requests sent |
| `-no-ui` | `false` | Disable the live dashboard, print plain hit lines instead |

---

## Dashboard preview

While running, BackupHawk keeps the logo, progress bar, and results counter fixed
at the top of the screen, with the 10 most recent probe results scrolling
underneath:

```
 Target : example.com
 Progress [████████████████████████████░░░░░░░░░░░░] 63.40% (2999/4730)
 Hits: 3      Errors: 0      Elapsed: 12s

 Recent activity
 ──────────────────────────────────────────────────────────────────────────
 [404] https://example.com/example-old.7z
 [200] https://example.com/example.sql.gz                          size=48213
 [404] https://example.com/staging.env
 [403] https://example.com/htdocs.zip                               size=0
 [404] https://example.com/backup-example.mdb
 [404] https://example.com/dumps.toml
 [404] https://example.com/www-data.orig
 [404] https://example.com/db.example.ini
 [404] https://example.com/cms.save
 [404] https://example.com/example_com.config
```

Hits show their verification verdict inline:

```
[200] https://example.com/example.sql.gz   size=48213 ct=application/gzip        verdict=CONFIRMED (magic bytes match .tar.gz signature)
[200] https://example.com/htdocs.zip       size=612   ct=text/html               verdict=SUSPICIOUS (body looks like an HTML page, not a file)
[200] https://example.com/example.cfg      size=340   ct=text/plain              verdict=UNKNOWN (no signature/content-type reference available for this extension)
```

---

## Disclaimer

BackupHawk is provided for legitimate security research, penetration testing, and
bug bounty work where you have explicit authorization to test the target. The
author is not responsible for misuse of this tool.
