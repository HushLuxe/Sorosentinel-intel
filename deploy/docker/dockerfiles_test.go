// Package docker holds no code: this test checks the production Dockerfiles
// in this directory and the repo's .dockerignore (intel #235).
package docker

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// required are the images that ship. Others matching Dockerfile.* are checked
// too, so a new one cannot be added without a non-root USER.
var required = []string{"Dockerfile.intel-api", "Dockerfile.intel-worker"}

var digestRe = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

type instruction struct {
	line int
	cmd  string // upper case
	args string
}

// parse splits a Dockerfile into instructions, dropping comments and joining
// lines continued with a trailing backslash.
func parse(t *testing.T, path string) []instruction {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []instruction
	var cur strings.Builder
	start := 0
	for i, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if cur.Len() == 0 && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if cur.Len() == 0 {
			start = i + 1
		}
		if cont, ok := strings.CutSuffix(trimmed, `\`); ok {
			cur.WriteString(cont + " ")
			continue
		}
		cur.WriteString(trimmed)
		cmd, args, _ := strings.Cut(cur.String(), " ")
		out = append(out, instruction{line: start, cmd: strings.ToUpper(cmd), args: strings.TrimSpace(args)})
		cur.Reset()
	}
	if cur.Len() != 0 {
		t.Fatalf("%s: ends inside a continued line", path)
	}
	return out
}

func dockerfiles(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob("Dockerfile.*")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range required {
		if !slices.Contains(paths, name) {
			t.Fatalf("%s is missing from deploy/docker", name)
		}
	}
	return paths
}

// nonRoot reports whether a USER value names a user other than root. A value
// built from a variable cannot be checked here, so it is refused.
func nonRoot(v string) bool {
	if v == "" || strings.ContainsAny(v, "$ \t") {
		return false
	}
	user, group, hasGroup := strings.Cut(v, ":")
	if isRoot(user) {
		return false
	}
	return !hasGroup || !isRoot(group)
}

func isRoot(id string) bool {
	return id == "" || id == "root" || strings.TrimLeft(id, "0") == ""
}

func TestDockerfilesRunAsNonRoot(t *testing.T) {
	for _, path := range dockerfiles(t) {
		t.Run(path, func(t *testing.T) {
			ins := parse(t, path)
			// The runtime user is the last USER after the last FROM.
			user, final := "", false
			for _, in := range ins {
				switch in.cmd {
				case "FROM":
					user, final = "", true
				case "USER":
					user = in.args
				}
			}
			if !final {
				t.Fatal("no FROM instruction")
			}
			if user == "" {
				t.Fatal("final stage declares no USER, so the container runs as root")
			}
			if !nonRoot(user) {
				t.Fatalf("final stage runs as USER %q; want a fixed non-root uid:gid", user)
			}
		})
	}
}

func TestDockerfilesPinBaseImages(t *testing.T) {
	for _, path := range dockerfiles(t) {
		t.Run(path, func(t *testing.T) {
			stages := map[string]bool{}
			for _, in := range parse(t, path) {
				if in.cmd != "FROM" {
					continue
				}
				f := strings.Fields(in.args)
				for len(f) > 0 && strings.HasPrefix(f[0], "--") {
					f = f[1:]
				}
				if len(f) == 0 {
					t.Fatalf("line %d: FROM without an image", in.line)
				}
				image := f[0]
				if len(f) >= 3 && strings.EqualFold(f[1], "AS") {
					stages[strings.ToLower(f[2])] = true
				}
				if image == "scratch" || stages[strings.ToLower(image)] {
					continue
				}
				if !digestRe.MatchString(image) {
					t.Errorf("line %d: base image %q is not pinned by sha256 digest", in.line, image)
				}
			}
		})
	}
}

// secretName matches files that must never enter an image.
var secretName = regexp.MustCompile(`(^|/)(\.env[^/]*|[^/]*\.pem)$`)

func TestDockerfilesCopyNoSecrets(t *testing.T) {
	for _, path := range dockerfiles(t) {
		t.Run(path, func(t *testing.T) {
			for _, in := range parse(t, path) {
				if in.cmd != "COPY" && in.cmd != "ADD" {
					continue
				}
				var srcs []string
				for _, f := range strings.Fields(in.args) {
					if strings.HasPrefix(f, "--from=") {
						srcs = nil // copied from another stage, not the build context
						break
					}
					if !strings.HasPrefix(f, "--") {
						srcs = append(srcs, f)
					}
				}
				if len(srcs) > 1 {
					srcs = srcs[:len(srcs)-1] // the last argument is the destination
				}
				for _, s := range srcs {
					if secretName.MatchString(s) {
						t.Errorf("line %d: %s copies %q into the image", in.line, in.cmd, s)
					}
				}
			}
		})
	}
}

// ignoreRule is one .dockerignore line compiled the way Docker reads it:
// paths are relative to the context root, `*` and `?` stay within one path
// segment, and `**` spans any number of directories, including none.
type ignoreRule struct {
	re     *regexp.Regexp
	negate bool
}

func compileIgnore(t *testing.T, pattern string) ignoreRule {
	t.Helper()
	r := ignoreRule{}
	if p, ok := strings.CutPrefix(pattern, "!"); ok {
		r.negate, pattern = true, p
	}
	pattern = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(pattern)), "/")
	if strings.ContainsAny(pattern, `[\`) {
		t.Fatalf(".dockerignore pattern %q uses syntax this test does not model; extend compileIgnore", pattern)
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch {
		case strings.HasPrefix(pattern[i:], "**/"):
			b.WriteString("(.*/)?")
			i += 2
		case strings.HasPrefix(pattern[i:], "**"):
			b.WriteString(".*")
			i++
		case pattern[i] == '*':
			b.WriteString("[^/]*")
		case pattern[i] == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	b.WriteString("$")
	r.re = regexp.MustCompile(b.String())
	return r
}

func loadIgnore(t *testing.T) []ignoreRule {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", ".dockerignore"))
	if err != nil {
		t.Fatal(err)
	}
	var rules []ignoreRule
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rules = append(rules, compileIgnore(t, line))
	}
	return rules
}

// excluded reports whether Docker leaves path out of the build context. A
// rule that matches a parent directory covers everything under it, and the
// last matching rule wins.
func excluded(rules []ignoreRule, path string) bool {
	out := false
	for _, r := range rules {
		for p := path; ; {
			if r.re.MatchString(p) {
				out = !r.negate
				break
			}
			i := strings.LastIndex(p, "/")
			if i < 0 {
				break
			}
			p = p[:i]
		}
	}
	return out
}

func TestDockerignoreKeepsSecretsOutOfContext(t *testing.T) {
	rules := loadIgnore(t)
	for _, p := range []string{
		".env",
		".env.local",
		".env.production",
		"deploy/.env",
		"cmd/intel-worker/.env.production",
		"signing.pem",
		"keys/snapshot-signing.pem",
		"internal/snapshot/testdata/key.pem",
		".git/config",
		".claude/settings.local.json",
	} {
		if !excluded(rules, p) {
			t.Errorf(".dockerignore lets %s into the build context", p)
		}
	}
}

// The images build with `COPY . .`, so over-excluding breaks them; keep what
// the Dockerfiles need.
func TestDockerignoreKeepsBuildInputs(t *testing.T) {
	rules := loadIgnore(t)
	for _, p := range []string{
		"go.mod",
		"go.sum",
		"cmd/intel-api/main.go",
		"cmd/intel-worker/main.go",
		"internal/store/cmd/migrate/main.go",
		"internal/snapshot/snapshot.go",
		"config/reference-assets.testnet.json",
	} {
		if excluded(rules, p) {
			t.Errorf(".dockerignore drops %s, which the images need", p)
		}
	}
}

func TestIgnoreMatcher(t *testing.T) {
	rules := []ignoreRule{
		compileIgnore(t, "*.md"),
		compileIgnore(t, "**/*.pem"),
		compileIgnore(t, "build"),
		compileIgnore(t, "!README.md"),
	}
	cases := map[string]bool{
		"notes.md":        true,
		"docs/notes.md":   false, // `*` stays at the root
		"README.md":       false, // re-included by the later rule
		"a.pem":           true,  // `**/` also matches zero directories
		"x/y/a.pem":       true,
		"build/out/bin":   true, // a matched directory covers its children
		"builder/main.go": false,
	}
	for p, want := range cases {
		if got := excluded(rules, p); got != want {
			t.Errorf("excluded(%q) = %v, want %v", p, got, want)
		}
	}
}
