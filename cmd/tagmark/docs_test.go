package main

import (
	"bytes"
	"os"
	"testing"
)

// The public repo carries its own copy of two documents. In the development
// repo the originals are one folder up, and the copies must match them.
func TestPublicDocsMatch(t *testing.T) {
	if _, err := os.Stat("../../../go.work"); err != nil {
		t.Skip("not in the development repo: there is nothing to compare with")
	}
	for _, name := range []string{"docs/threat-model.md", "SECURITY.md"} {
		ours, err := os.ReadFile("../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		original, err := os.ReadFile("../../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ours, original) {
			t.Errorf("client/%s differs from %s", name, name)
		}
	}
}
