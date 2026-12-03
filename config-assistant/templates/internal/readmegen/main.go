// Command readmegen rewrites the repository README's fenced game blocks from
// the embedded templates.
//
// It is run by `go generate ./...` from the config-assistant module: go generate
// executes it in the templates package directory, which is two levels below the
// repository root, so the README is at ../../README.md from there.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/luskaner/ageServerLauncherCompanion/config-assistant/templates"
)

func main() {
	path := filepath.Join("..", "..", "README.md")
	content, err := os.ReadFile(path)
	if err != nil {
		fail("read %s: %v", path, err)
	}
	rendered, err := templates.RenderReadme(string(content))
	if err != nil {
		fail("%v", err)
	}
	if rendered == string(content) {
		fmt.Println("README.md is up to date")
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		fail("stat %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(rendered), info.Mode().Perm()); err != nil {
		fail("write %s: %v", path, err)
	}
	fmt.Println("README.md updated from config-assistant/templates/files")
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "readmegen: "+format+"\n", args...)
	os.Exit(1)
}
