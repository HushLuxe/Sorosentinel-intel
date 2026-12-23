package wording

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docsSite is the GitHub Pages tree published from this repo (docs/site). It is
// public prose, so it has the same teeth as the registry lint: every page is
// checked for blocked terms here (wordlint -docs runs the same check in
// `make lint`), plus the structural things that make a page render at all and
// not dead-end.
const docsSite = "../../docs/site"

var markdownLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)

func TestDocsSitePagesRenderAndResolve(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	pages, problems, err := lintSiteDocs(docsSite, reg)
	if err != nil {
		t.Fatalf("%v (the docs site must exist for this test to mean anything)", err)
	}
	if len(pages) == 0 {
		t.Fatalf("%s holds no markdown pages", docsSite)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// TestSiteDocsBlockedTermFixture proves the docs/site walk actually reaches
// nested pages and that a blocked term in one fails with its filename and
// line, instead of the walk silently matching nothing.
func TestSiteDocsBlockedTermFixture(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writePage(t, filepath.Join(root, "index.md"),
		"---\ntitle: Fixture\n---\n\nNo signals were observed as of the stated time.\n")
	bad := filepath.Join(root, "reference", "bad.md")
	writePage(t, bad,
		"---\ntitle: Fixture\n---\n\nThis page calls the asset a scam.\n")

	pages, problems, err := lintSiteDocs(root, reg)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 2 {
		t.Fatalf("walked %d pages, want 2 (including the nested page): %v", len(pages), pages)
	}
	wantWhere := bad + ":5"
	if len(problems) != 1 || problems[0].Where != wantWhere ||
		!strings.Contains(problems[0].Msg, "blocked terms: scam") {
		t.Fatalf("problems = %v, want one blocked-term problem at %s", problems, wantWhere)
	}
}

// TestSiteDocsEmptyTreeFails proves an empty docs tree trips the file-count
// guard instead of passing on a silent empty glob.
func TestSiteDocsEmptyTreeFails(t *testing.T) {
	reg, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	pages, _, err := lintSiteDocs(t.TempDir(), reg)
	if err == nil || !strings.Contains(err.Error(), "holds no markdown pages") {
		t.Fatalf("empty tree: pages = %v, err = %v, want a no-markdown-pages error", pages, err)
	}
	if len(pages) != 0 {
		t.Fatalf("empty tree walked %d pages, want 0", len(pages))
	}
}

func writePage(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// lintSiteDocs walks every markdown page under root and checks each one for
// blocked terms, a renderable frontmatter block, and internal links that
// resolve inside the tree. A tree with no markdown pages is an error, so a
// moved or renamed docs/site cannot turn this into a no-op.
func lintSiteDocs(root string, reg *Registry) (pages []string, problems []Problem, err error) {
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && filepath.Ext(path) == ".md" {
			pages = append(pages, path)
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("walk %s: %w", root, err)
	}
	if len(pages) == 0 {
		return pages, nil, fmt.Errorf("%s holds no markdown pages", root)
	}

	for _, page := range pages {
		raw, err := os.ReadFile(page)
		if err != nil {
			return pages, problems, fmt.Errorf("%s: %w", page, err)
		}
		text := string(raw)

		problems = append(problems, reg.LintDocument(page, text)...)

		// Jekyll only turns a file into a page when it opens with a frontmatter
		// block; without one the .md is copied verbatim and served as plain text,
		// so every link to it 404s on the published site.
		if !strings.HasPrefix(text, "---\n") {
			problems = append(problems, Problem{Where: page, Msg: "no frontmatter block, so Jekyll will not render it"})
		} else {
			fm, _, found := strings.Cut(text[4:], "\n---\n")
			if !found {
				problems = append(problems, Problem{Where: page, Msg: "frontmatter block is never closed"})
			} else if !strings.Contains(fm, "title:") {
				problems = append(problems, Problem{Where: page, Msg: "frontmatter has no title, so the page has an empty accessible name"})
			}
		}

		for _, m := range markdownLink.FindAllStringSubmatch(text, -1) {
			target := m[1]
			if strings.HasPrefix(target, "#") || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			if _, scoped, ok := strings.Cut(target, ":"); ok && !strings.Contains(scoped, "/") {
				problems = append(problems, Problem{Where: page, Msg: fmt.Sprintf("link target %q looks like a scheme-less external URL", target)})
				continue
			}
			rel := strings.TrimSuffix(strings.TrimSuffix(target, ".html"), ".md")
			rel = strings.TrimSuffix(strings.TrimSuffix(rel, "/index"), "/")
			dir := filepath.Dir(page)
			candidates := []string{
				filepath.Join(dir, rel+".md"),
				filepath.Join(dir, rel+".html"),
				filepath.Join(dir, rel),
			}
			if !anyExists(candidates) {
				problems = append(problems, Problem{Where: page, Msg: fmt.Sprintf("link target %q resolves to no file in the tree", target)})
			}
		}
	}
	return pages, problems, nil
}

func anyExists(paths []string) bool {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}
