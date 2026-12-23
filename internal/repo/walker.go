// Package repo implements --repo mode: static checks on a local source tree
// before it is deployed.
package repo

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// File is one readable text file from the repository.
type File struct {
	Rel     string // slash-separated path relative to the root
	Body    string
	IsEnv   bool // .env, .env.local, .env.production, ... (not .env.example)
	Ignored bool // matched by a .gitignore in the tree
}

// WalkOptions limits how much is read.
type WalkOptions struct {
	MaxFileBytes int64
	MaxFiles     int
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true,
	"__pycache__": true, ".turbo": true, ".cache": true, ".idea": true, ".vscode": true,
}

var skipFiles = map[string]bool{
	"package-lock.json": true, "pnpm-lock.yaml": true, "yarn.lock": true,
	"bun.lock": true, "go.sum": true, "Cargo.lock": true, "composer.lock": true,
}

var envRe = regexp.MustCompile(`^\.env(\..+)?$`)

var envTemplateSuffixes = []string{".example", ".sample", ".template", ".dist"}

// isEnvTemplateName reports whether base is a documented env template such as
// .env.example, which lists variable names with placeholder values rather than
// real secrets.
func isEnvTemplateName(base string) bool {
	if !envRe.MatchString(base) {
		return false
	}
	for _, suffix := range envTemplateSuffixes {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

func isEnvName(base string) bool {
	return envRe.MatchString(base) && !isEnvTemplateName(base)
}

// Walk reads text files under root, skipping dependencies, binaries and
// very large files.
func Walk(root string, opts WalkOptions) ([]File, []string, error) {
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = 2 << 20
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = 5000
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() {
		return nil, nil, fmt.Errorf("%s is not a directory", root)
	}

	ig := ignoreTree{}
	var (
		files    []File
		warnings []string
	)
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entry: skip
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			// Load before the directory's files are visited: ".env" sorts
			// before ".gitignore".
			rel, _ := filepath.Rel(root, p)
			ig.load(p, filepath.ToSlash(rel))
			return nil
		}
		if skipFiles[d.Name()] || !d.Type().IsRegular() {
			return nil
		}
		if len(files) >= opts.MaxFiles {
			warnings = append(warnings, fmt.Sprintf("stopped after reaching the %d-file limit (raise it with --max-files)", opts.MaxFiles))
			return filepath.SkipAll
		}
		fi, err := d.Info()
		if err != nil || fi.Size() > opts.MaxFileBytes || fi.Size() == 0 {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		head := b
		if len(head) > 8000 {
			head = head[:8000]
		}
		if bytes.IndexByte(head, 0) >= 0 {
			return nil // binary
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		files = append(files, File{
			Rel:     rel,
			Body:    string(b),
			IsEnv:   isEnvName(d.Name()),
			Ignored: ig.matches(rel),
		})
		return nil
	})
	return files, warnings, err
}
