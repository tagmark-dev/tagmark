package clientaudit

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
)

const (
	asarMaxHeaderBytes = 32 << 20 // 32 MiB cap on ASAR JSON header
	asarMaxDepth       = 64
	asarMaxEntries     = 250000
)

// ASAREntry is one file inside an Electron app.asar archive.
type ASAREntry struct {
	Path     string // forward-slash path inside archive, e.g. "resources/umber-finch.bin"
	Size     int64
	Offset   int64 // absolute byte offset inside the .asar file (valid when !Unpacked && Link == "")
	Unpacked bool
	Link     string
}

// ASARArchive provides bounded, read-only streaming access to an app.asar file
// without extracting anything to disk.
type ASARArchive struct {
	f          *os.File
	fileSize   int64
	dataOffset int64
	Entries    []ASAREntry
	BadNames   int // count of invalid/traversal entry names skipped
}

type asarHeaderNode struct {
	Files    map[string]*asarHeaderNode `json:"files"`
	Size     int64                      `json:"size"`
	Offset   json.RawMessage            `json:"offset"`
	Unpacked bool                       `json:"unpacked"`
	Link     string                     `json:"link"`
}

// OpenASAR opens and parses an Electron ASAR archive header.
func OpenASAR(filePath string) (*ASARArchive, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, errors.New("asar: open failed")
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, errors.New("asar: stat failed")
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("asar: not a regular file")
	}
	fileSize := info.Size()
	if fileSize < 16 {
		f.Close()
		return nil, errors.New("asar: file too small to contain header")
	}

	var pre [16]byte
	if _, err := io.ReadFull(f, pre[:]); err != nil {
		f.Close()
		return nil, errors.New("asar: truncated preamble")
	}
	sizePicklePayload := binary.LittleEndian.Uint32(pre[0:4])
	headerPickleSize := binary.LittleEndian.Uint32(pre[4:8])
	headerPayloadSize := binary.LittleEndian.Uint32(pre[8:12])
	jsonLen := binary.LittleEndian.Uint32(pre[12:16])

	if sizePicklePayload != 4 {
		f.Close()
		return nil, fmt.Errorf("asar: unexpected size pickle payload %d", sizePicklePayload)
	}
	if headerPickleSize < 8 || headerPickleSize > asarMaxHeaderBytes {
		f.Close()
		return nil, fmt.Errorf("asar: invalid header size %d", headerPickleSize)
	}
	dataOffset := int64(8) + int64(headerPickleSize)
	if dataOffset > fileSize {
		f.Close()
		return nil, fmt.Errorf("asar: header extends beyond EOF (%d > %d)", dataOffset, fileSize)
	}
	if int64(headerPayloadSize) > int64(headerPickleSize)-4 {
		f.Close()
		return nil, fmt.Errorf("asar: invalid header payload size %d", headerPayloadSize)
	}
	if int64(jsonLen) == 0 || int64(16)+int64(jsonLen) > dataOffset {
		f.Close()
		return nil, fmt.Errorf("asar: invalid header JSON length %d", jsonLen)
	}

	hdrBytes := make([]byte, jsonLen)
	if _, err := io.ReadFull(f, hdrBytes); err != nil {
		f.Close()
		return nil, errors.New("asar: truncated header JSON")
	}

	var root asarHeaderNode
	if err := json.Unmarshal(hdrBytes, &root); err != nil {
		f.Close()
		return nil, errors.New("asar: invalid header JSON")
	}
	if root.Files == nil {
		f.Close()
		return nil, errors.New("asar: header missing root files map")
	}

	var entries []ASAREntry
	badNames := 0
	if err := walkASARNode("", &root, 0, false, dataOffset, fileSize, &entries, &badNames); err != nil {
		f.Close()
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	return &ASARArchive{
		f:          f,
		fileSize:   fileSize,
		dataOffset: dataOffset,
		Entries:    entries,
		BadNames:   badNames,
	}, nil
}

func walkASARNode(prefix string, node *asarHeaderNode, depth int, parentUnpacked bool, dataOffset, fileSize int64, out *[]ASAREntry, badNames *int) error {
	if node == nil {
		return nil
	}
	if depth > asarMaxDepth {
		return fmt.Errorf("asar: directory nesting exceeds limit (%d)", asarMaxDepth)
	}
	unpacked := parentUnpacked || node.Unpacked
	if node.Files != nil {
		for name, child := range node.Files {
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
				*badNames++
				continue
			}
			childPath := name
			if prefix != "" {
				childPath = path.Join(prefix, name)
			}
			if err := walkASARNode(childPath, child, depth+1, unpacked, dataOffset, fileSize, out, badNames); err != nil {
				return err
			}
		}
		return nil
	}

	if prefix == "" {
		return nil
	}
	if len(*out) >= asarMaxEntries {
		return fmt.Errorf("asar: entry count exceeds limit (%d)", asarMaxEntries)
	}
	if node.Size < 0 {
		return errors.New("asar: negative file size in archive header")
	}
	e := ASAREntry{
		Path:     prefix,
		Size:     node.Size,
		Unpacked: unpacked,
		Link:     node.Link,
	}
	if !e.Unpacked && e.Link == "" {
		relOff, hasOffset, err := parseASAROffset(node.Offset)
		if err != nil {
			return errors.New("asar: unparseable entry offset")
		}
		if !hasOffset && e.Size > 0 {
			return errors.New("asar: missing offset for non-empty entry")
		}
		if relOff < 0 || relOff > fileSize-dataOffset || e.Size > fileSize-dataOffset-relOff {
			return errors.New("asar: entry offset/size out of archive bounds")
		}
		e.Offset = dataOffset + relOff
	}
	*out = append(*out, e)
	return nil
}

// parseASAROffset parses an ASAR JSON offset field (either quoted decimal string
// or JSON integer) without reflection-based json.Unmarshal.
func parseASAROffset(raw json.RawMessage) (int64, bool, error) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return 0, false, nil
	}
	if len(b) >= 2 && b[0] == '"' && b[len(b)-1] == '"' {
		inner := string(b[1 : len(b)-1])
		if inner == "" {
			return 0, false, nil
		}
		n, err := strconv.ParseInt(inner, 10, 64)
		return n, true, err
	}
	n, err := strconv.ParseInt(string(b), 10, 64)
	return n, true, err
}

// OpenEntry returns a bounded SectionReader over entry's contents inside the
// archive. Returns an error for unpacked files or symlinks.
func (a *ASARArchive) OpenEntry(e ASAREntry) (*io.SectionReader, error) {
	if e.Unpacked {
		return nil, errors.New("asar: entry is unpacked")
	}
	if e.Link != "" {
		return nil, errors.New("asar: entry is a link")
	}
	return io.NewSectionReader(a.f, e.Offset, e.Size), nil
}

// Close closes the underlying ASAR file handle.
func (a *ASARArchive) Close() error {
	if a == nil || a.f == nil {
		return nil
	}
	return a.f.Close()
}
