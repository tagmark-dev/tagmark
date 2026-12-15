// Package transcript finds Claude Code session transcripts and turns them
// into decoded text units, each labelled with where the text came from.
//
// The transcript line format is internal to Claude Code and changes between
// versions, so everything here is tolerant: an unknown shape loses its source
// label, never its scan.
package transcript

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Session is one Claude Code session: its main transcript plus any subagent
// transcripts stored under a folder named after it.
type Session struct {
	ID    string
	Files []string
}

// Project is one folder under the transcripts root. Claude Code keeps one
// per working directory, so it stands for a repo.
type Project struct {
	// Folder is the folder name: the working directory with every
	// non-alphanumeric character replaced by "-". It is lossy; the cwd
	// recorded inside the lines is the better label.
	Folder   string
	Sessions []Session
}

// Discovery is what Discover found.
type Discovery struct {
	Projects []Project
	// SetAside counts transcript copies Claude Code moved aside
	// (".orphaned-" and ".superseded-" files). They duplicate a live session.
	SetAside int
	// Unreadable counts folders that could not be listed.
	Unreadable int
}

const ext = ".jsonl"

// setAside reports whether name is a copy Claude Code set aside:
// <session>.orphaned-<time>-<suffix>.jsonl or <session>.jsonl.superseded-<time>.
func setAside(name string) bool {
	return strings.Contains(name, ".orphaned-") || strings.Contains(name, ext+".superseded-")
}

// Discover lists the sessions under root (normally ~/.claude/projects). If
// root itself holds transcripts, it is treated as a single project.
func Discover(root string) (Discovery, error) {
	var d Discovery
	entries, err := os.ReadDir(root)
	if err != nil {
		return d, err
	}
	if hasTopLevel(entries) {
		if p := discoverProject(root, filepath.Base(root), &d); len(p.Sessions) > 0 {
			d.Projects = append(d.Projects, p)
		}
		return d, nil
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if p := discoverProject(filepath.Join(root, e.Name()), e.Name(), &d); len(p.Sessions) > 0 {
			d.Projects = append(d.Projects, p)
		}
	}
	return d, nil
}

func hasTopLevel(entries []os.DirEntry) bool {
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ext) {
			return true
		}
	}
	return false
}

func discoverProject(dir, folder string, d *Discovery) Project {
	p := Project{Folder: folder}
	entries, err := os.ReadDir(dir)
	if err != nil {
		d.Unreadable++
		return p
	}
	byID := map[string]*Session{}
	var order []string
	add := func(id, path string) {
		s := byID[id]
		if s == nil {
			s = &Session{ID: id}
			byID[id] = s
			order = append(order, id)
		}
		s.Files = append(s.Files, path)
	}
	for _, e := range entries {
		name := e.Name()
		switch {
		case e.Type().IsRegular():
			if setAside(name) {
				d.SetAside++
			} else if strings.HasSuffix(name, ext) {
				add(strings.TrimSuffix(name, ext), filepath.Join(dir, name))
			}
		case e.IsDir():
			// <session>/subagents/*.jsonl and anything else stored under
			// a session's folder belongs to that session.
			sub := filepath.Join(dir, name)
			err := filepath.WalkDir(sub, func(path string, de fs.DirEntry, err error) error {
				if err != nil {
					d.Unreadable++
					if de != nil && de.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				if !de.Type().IsRegular() {
					return nil
				}
				if setAside(de.Name()) {
					d.SetAside++
				} else if strings.HasSuffix(de.Name(), ext) {
					add(name, path)
				}
				return nil
			})
			if err != nil {
				d.Unreadable++
			}
		}
	}
	sort.Strings(order)
	for _, id := range order {
		s := byID[id]
		sort.Strings(s.Files)
		p.Sessions = append(p.Sessions, *s)
	}
	return p
}
