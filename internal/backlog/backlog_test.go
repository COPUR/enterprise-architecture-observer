package backlog

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseRepoExtractsBacklogAndTodoCounts(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "BACKLOG.md"), []byte("## Epic 1\n- [x] Ship Go CLI\n- [ ] Add telemetry\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "TODO.md"), []byte("### Today\n* [X] Verify gate\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := ParseRepo("sample", dir)
	if got.OpenCount != 1 || got.DoneCount != 2 || len(got.Files) != 2 {
		t.Fatalf("unexpected parse result: %+v", got)
	}
	if got.Stories[0].Section != "Epic 1" || !got.Stories[0].Done {
		t.Fatalf("unexpected first story: %+v", got.Stories[0])
	}
}
