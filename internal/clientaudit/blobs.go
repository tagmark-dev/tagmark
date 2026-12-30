package clientaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"math"
	"path"
	"strings"
)

const (
	// HighEntropyThreshold flags encrypted/obfuscated blobs (Shannon bits/byte).
	HighEntropyThreshold = 7.5
	// MinBlobBytes avoids flagging tiny random keys/IVs or small metadata chunks.
	MinBlobBytes = 4096
	// MaxHashBytes bounds full-file hashing for single gigantic files.
	MaxHashBytes = 256 << 20 // 256 MiB
)

type streamMetrics struct {
	SHA256  string
	Size    int64
	Entropy float64
	Magic   string
	Prefix  []byte
}

// measureReader streams r in one pass to compute SHA-256, exact size, Shannon
// entropy (bits/byte, 0..8), and magic-byte classification.
func measureReader(r io.Reader) (streamMetrics, error) {
	buf := make([]byte, 32*1024)
	return measureReaderBuf(r, buf)
}

func measureReaderBuf(r io.Reader, buf []byte) (streamMetrics, error) {
	if len(buf) == 0 {
		buf = make([]byte, 32*1024)
	}
	h := sha256.New()
	var counts [256]uint64
	var total int64
	var prefix []byte
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = h.Write(chunk)
			if len(prefix) < 64 {
				need := 64 - len(prefix)
				if need > len(chunk) {
					need = len(chunk)
				}
				prefix = append(prefix, chunk[:need]...)
			}
			for _, b := range chunk {
				counts[b]++
			}
			total += int64(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return streamMetrics{}, err
		}
	}
	ent := shannonEntropy(&counts, total)
	return streamMetrics{
		SHA256:  hex.EncodeToString(h.Sum(nil)),
		Size:    total,
		Entropy: math.Round(ent*100) / 100,
		Magic:   detectMagic(prefix),
		Prefix:  prefix,
	}, nil
}

func shannonEntropy(counts *[256]uint64, total int64) float64 {
	if total <= 0 {
		return 0
	}
	ft := float64(total)
	var sum float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / ft
		sum -= p * math.Log2(p)
	}
	return sum
}

// detectMagic identifies common executable, Wasm, archive, media, and font
// container headers from the first bytes of a file.
func detectMagic(b []byte) string {
	if len(b) >= 4 {
		switch {
		case b[0] == 0x00 && b[1] == 'a' && b[2] == 's' && b[3] == 'm':
			return "wasm"
		case b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F':
			return "elf"
		case (b[0] == 0xfe && b[1] == 0xed && b[2] == 0xfa && (b[3] == 0xce || b[3] == 0xcf)) ||
			(b[0] == 0xcf && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe) ||
			(b[0] == 0xce && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe) ||
			(b[0] == 0xca && b[1] == 0xfe && b[2] == 0xba && b[3] == 0xbe) ||
			(b[0] == 0xbe && b[1] == 0xba && b[2] == 0xfe && b[3] == 0xca):
			return "macho"
		case b[0] == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G':
			return "png"
		case b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff:
			return "jpeg"
		case b[0] == 'G' && b[1] == 'I' && b[2] == 'F' && b[3] == '8':
			return "gif"
		case b[0] == 'w' && b[1] == 'O' && b[2] == 'F' && b[3] == '2':
			return "woff2"
		case b[0] == 'w' && b[1] == 'O' && b[2] == 'F' && b[3] == 'F':
			return "woff"
		case b[0] == 'P' && b[1] == 'K' && (b[2] == 0x03 || b[2] == 0x05 || b[2] == 0x07):
			return "zip"
		case b[0] == 0x28 && b[1] == 0xb5 && b[2] == 0x2f && b[3] == 0xfd:
			return "zstd"
		case b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F':
			return "pdf"
		case b[0] == 'O' && b[1] == 'g' && b[2] == 'g' && b[3] == 'S':
			return "ogg"
		case b[0] == 'i' && b[1] == 'c' && b[2] == 'n' && b[3] == 's':
			return "icns"
		case b[0] == 'R' && b[1] == 'I' && b[2] == 'F' && b[3] == 'F' && len(b) >= 12 && string(b[8:12]) == "WEBP":
			return "webp"
		case b[0] == 0x00 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00:
			return "ttf"
		case b[0] == 'O' && b[1] == 'T' && b[2] == 'T' && b[3] == 'O':
			return "otf"
		case b[0] == 'b' && b[1] == 'p' && b[2] == 'l' && b[3] == 'i':
			return "bplist"
		case len(b) >= 16 && string(b[:15]) == "SQLite format 3":
			return "sqlite"
		case len(b) >= 8 && string(b[4:8]) == "ftyp":
			return "mp4"
		}
	}
	if len(b) >= 2 {
		switch {
		case b[0] == 0x1f && b[1] == 0x8b:
			return "gzip"
		case b[0] == 'M' && b[1] == 'Z':
			return "pe"
		case b[0] == 'B' && b[1] == 'Z':
			return "bzip2"
		}
	}
	return "unknown"
}

var textExtensions = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".jsx": true,
	".json": true, ".jsonl": true, ".html": true, ".htm": true, ".css": true, ".scss": true,
	".svg": true, ".xml": true, ".plist": true, ".md": true, ".txt": true, ".yml": true,
	".yaml": true, ".toml": true, ".ini": true, ".cfg": true, ".conf": true, ".sh": true,
	".bash": true, ".zsh": true, ".py": true, ".rb": true, ".go": true, ".rs": true,
	".map": true, ".strings": true, ".entitlements": true, ".pem": true, ".crt": true,
	".csv": true, ".sql": true, ".graphql": true, ".gql": true, ".proto": true,
}

var nativeExtensions = map[string]bool{
	".node": true, ".dylib": true, ".so": true, ".dll": true, ".exe": true,
}

var benignCompressedExtensions = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true,
	".icns": true, ".avif": true, ".bmp": true, ".tiff": true, ".tif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp3": true, ".mp4": true, ".m4a": true, ".wav": true, ".ogg": true, ".webm": true, ".flac": true,
	".car": true, ".nib": true, ".pdf": true, ".pak": true,
	".zip": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true, ".zst": true, ".br": true,
	".sqlite": true, ".db": true,
}

var benignCompressedMagic = map[string]bool{
	"png": true, "jpeg": true, "gif": true, "webp": true, "icns": true,
	"woff": true, "woff2": true, "ttf": true, "otf": true,
	"zip": true, "gzip": true, "bzip2": true, "zstd": true,
	"pdf": true, "ogg": true, "mp4": true, "sqlite": true, "bplist": true,
}

var benignBlobNames = map[string]bool{
	"snapshot_blob.bin":              true,
	"v8_context_snapshot.bin":        true,
	"v8_context_snapshot.arm64.bin":  true,
	"v8_context_snapshot.x86_64.bin": true,
	"icudtl.dat":                     true,
	"resources.pak":                  true,
	"chrome_100_percent.pak":         true,
	"chrome_200_percent.pak":         true,
	"headless_lib_data.pak":          true,
	"headless_lib_strings.pak":       true,
}

var interestingBlobExtensions = map[string]bool{
	".bin": true, ".dat": true, ".enc": true, ".blob": true, ".raw": true, ".data": true,
	".wasm": true, ".model": true, ".onnx": true, ".gguf": true,
}

func isTextFile(relPath string) bool {
	ext := strings.ToLower(path.Ext(relPath))
	if textExtensions[ext] {
		return true
	}
	base := strings.ToLower(path.Base(relPath))
	switch base {
	case "license", "readme", "notice", "changelog", "copying", "authors", "third_party_notices":
		return true
	}
	return false
}

func isEndpointScanCandidate(relPath string) bool {
	ext := strings.ToLower(path.Ext(relPath))
	switch ext {
	case ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".html", ".htm", ".yml", ".yaml", ".toml":
		return !strings.HasSuffix(strings.ToLower(relPath), ".d.ts")
	default:
		return false
	}
}

func isBenignBlobName(entryPath string, inASAR bool) bool {
	// Apple code-signature seal manifests live on disk under Contents/, never
	// inside an ASAR archive.
	if !inASAR {
		if entryPath == "Contents/CodeResources" || strings.HasPrefix(entryPath, "Contents/_CodeSignature/") {
			return true
		}
	}
	base := strings.ToLower(path.Base(entryPath))
	if benignBlobNames[base] {
		return true
	}
	if strings.HasPrefix(base, "v8_context_snapshot") && strings.HasSuffix(base, ".bin") {
		return true
	}
	return false
}

// shouldMeasureArtifact reports whether a file path is worth streaming for
// SHA-256 + entropy + magic classification. oversized is true when the file
// would have been measured but exceeded MaxHashBytes.
func shouldMeasureArtifact(entryPath string, size int64) (measure bool, oversized bool) {
	if size <= 0 {
		return false, false
	}
	ext := strings.ToLower(path.Ext(entryPath))
	want := false
	switch {
	case ext == ".wasm" || nativeExtensions[ext] || interestingBlobExtensions[ext]:
		want = true
	case isTextFile(entryPath) || benignCompressedExtensions[ext]:
		want = false
	default:
		want = size >= MinBlobBytes
	}
	if !want {
		return false, false
	}
	if size > MaxHashBytes {
		return false, true
	}
	return true, false
}

// classifyArtifact turns raw stream metrics into a tracked Artifact (or ok=false
// when the file is ordinary/uninteresting). storedPath is recorded in Artifact.Path
// (e.g. "Contents/Resources/app.asar:resources/foo.bin"), while entryPath is the
// clean archive-relative or bundle-relative path used for extension/basename checks.
func classifyArtifact(storedPath, entryPath string, inASAR bool, m streamMetrics) (Artifact, bool) {
	ext := strings.ToLower(path.Ext(entryPath))
	art := Artifact{
		Path:    storedPath,
		SHA256:  m.SHA256,
		Size:    m.Size,
		Entropy: m.Entropy,
		Magic:   m.Magic,
		InASAR:  inASAR,
	}

	// 1. WebAssembly — by extension OR magic bytes (catches disguised .bin/.dat).
	if ext == ".wasm" || m.Magic == "wasm" {
		art.Kind = "wasm"
		return art, true
	}

	// 2. Native executables and dynamic libraries.
	if nativeExtensions[ext] || m.Magic == "macho" || m.Magic == "elf" || (m.Magic == "pe" && (ext == ".exe" || ext == ".dll" || ext == ".node")) {
		art.Kind = "native"
		return art, true
	}

	// 3. Opaque / high-entropy blobs.
	isBenign := isBenignBlobName(entryPath, inASAR) || benignCompressedExtensions[ext] || benignCompressedMagic[m.Magic]
	if m.Size >= MinBlobBytes && m.Entropy > HighEntropyThreshold && !isBenign {
		art.Kind = "blob"
		art.Benign = false
		return art, true
	}
	if interestingBlobExtensions[ext] && m.Size >= MinBlobBytes {
		art.Kind = "blob"
		art.Benign = isBenign
		return art, true
	}

	return Artifact{}, false
}

// artifactEntryExt extracts the file extension of an artifact path, stripping
// any "<asar-path>:" prefix first so root-level ASAR entries are handled accurately.
func artifactEntryExt(storedPath string) string {
	p := storedPath
	if idx := strings.LastIndex(p, ".asar:"); idx >= 0 {
		p = p[idx+len(".asar:"):]
	}
	return strings.ToLower(path.Ext(p))
}
