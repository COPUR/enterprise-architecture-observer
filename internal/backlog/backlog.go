// Package backlog parses repository BACKLOG.md and TODO.md artifacts to track open and completed strategy items.
package backlog

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	reCheckbox = regexp.MustCompile(`^\s*[-*]\s+\[([ xX])\]\s+(.+)$`)
	reHeading  = regexp.MustCompile(`^#{1,4}\s+(.+)$`)
)

// StoryItem captures a single checkbox task or backlog story entry.
type StoryItem struct {
	Source  string `json:"source"`
	Section string `json:"section"`
	Title   string `json:"title"`
	Done    bool   `json:"done"`
}

// RepoBacklog aggregates backlog state for one repository.
type RepoBacklog struct {
	RepoName  string      `json:"repo_name"`
	RepoPath  string      `json:"repo_path"`
	Files     []string    `json:"files"`
	OpenCount int         `json:"open_count"`
	DoneCount int         `json:"done_count"`
	Stories   []StoryItem `json:"stories,omitempty"`
}

// ParseRepo reads root BACKLOG.md and TODO.md files in repoPath without descending into build trees.
func ParseRepo(repoName, repoPath string) RepoBacklog {
	out := RepoBacklog{RepoName: repoName, RepoPath: repoPath}
	for _, fname := range []string{"BACKLOG.md", "TODO.md"} {
		full := filepath.Join(repoPath, fname)
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		out.Files = append(out.Files, fname)
		section := "General"
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimRight(line, "\r")
			if m := reHeading.FindStringSubmatch(line); m != nil {
				section = strings.TrimSpace(m[1])
				continue
			}
			if m := reCheckbox.FindStringSubmatch(line); m != nil {
				done := strings.EqualFold(m[1], "x")
				title := strings.TrimSpace(m[2])
				if done {
					out.DoneCount++
				} else {
					out.OpenCount++
				}
				if len(out.Stories) < 50 {
					out.Stories = append(out.Stories, StoryItem{
						Source:  fname,
						Section: section,
						Title:   title,
						Done:    done,
					})
				}
			}
		}
	}
	return out
}
