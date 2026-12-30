package clientaudit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/tagmark-dev/tagmark/internal/rules"
)

const (
	maxWalkFiles            = 60000
	maxArtifactsPerSnapshot = 10000
	maxPackageJSONBytes     = 2 << 20   // 2 MiB cap on package.json
	asarMaxTotalReadBytes   = 512 << 20 // 512 MiB cumulative read budget per ASAR (defeats overlap bombs)
)

// Options configures Run.
type Options struct {
	StateDir        string // $TAGMARK_HOME (baselines stored under <StateDir>/clients/)
	Home            string
	Version         string // Tagmark CLI version
	Rules           *rules.Set
	ClientFilter    []string
	CustomPaths     []string
	SkipAuto        bool
	UpdateBaseline  bool
	IncludeBaseline bool
	Now             func() time.Time
	LookPath        func(string) (string, error)
}

// Run discovers AI clients, captures current snapshots, diffs against local
// baselines under StateDir, and returns a structured audit report.
func Run(ctx context.Context, opts Options) (*Report, error) {
	wallStart := time.Now()
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	ruleSet := opts.Rules
	if ruleSet == nil {
		var err error
		ruleSet, err = rules.Default()
		if err != nil {
			return nil, fmt.Errorf("load secret redaction rules: %w", err)
		}
	}
	opts.Rules = ruleSet

	targets, err := Discover(DiscoverOptions{
		Home:         opts.Home,
		LookPath:     opts.LookPath,
		Rules:        ruleSet,
		ClientFilter: opts.ClientFilter,
		CustomPaths:  opts.CustomPaths,
		SkipAuto:     opts.SkipAuto,
	})
	if err != nil {
		return nil, err
	}

	store := NewStore(opts.StateDir)
	epRedactor := newEndpointCollector(ruleSet)
	rep := &Report{
		TagmarkVersion: opts.Version,
		GeneratedAt:    now.UTC().Format(time.RFC3339),
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		BaselineDir:    epRedactor.redactPath(tildePath(store.Root, opts.Home)),
		Clients:        make([]ClientResult, 0, len(targets)),
		NotEvaluated: []string{
			"Mach-O/ELF bytecode disassembly",
			"OS-private TCC grants (e.g. Full Disk Access)",
			"runtime network egress",
		},
	}

	for _, t := range targets {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		res := auditTarget(ctx, t, store, opts, nowFn())
		rep.Clients = append(rep.Clients, res)
		accumulateSummary(&rep.Summary, res)
	}

	rep.DurationMS = time.Since(wallStart).Milliseconds()
	if rep.DurationMS < 0 {
		rep.DurationMS = 0
	}
	return rep, nil
}

func auditTarget(ctx context.Context, t Target, store Store, opts Options, now time.Time) ClientResult {
	epRedactor := newEndpointCollector(opts.Rules)
	res := ClientResult{
		ClientID:    t.ID,
		DisplayName: epRedactor.redactPath(t.DisplayName),
		Kind:        t.Kind,
		InstallPath: epRedactor.redactPath(tildePath(t.Path, opts.Home)),
	}

	snap, err := CaptureSnapshot(ctx, t, opts.Rules, opts.Home, now)
	if err != nil {
		res.Status = "error"
		res.Error = epRedactor.redactPath(err.Error())
		return res
	}
	res.DisplayName = snap.DisplayName
	res.InstallPath = snap.InstallPath
	res.Version = snap.Version
	res.Stats = snap.Stats
	res.NotEvaluated = snap.NotEvaluated

	prev, err := store.LoadBaseline(t.ID)
	if err != nil {
		// Allow --update-baseline to recover a corrupted baseline file cleanly.
		if opts.UpdateBaseline {
			if saveErr := store.SaveBaseline(snap, false, now); saveErr != nil {
				res.Status = "error"
				res.Error = epRedactor.redactPath(fmt.Sprintf("rebuild baseline: %v", saveErr))
				return res
			}
			res.Status = "baseline_updated"
			res.BaselineCapturedAt = snap.CapturedAt
			if opts.IncludeBaseline {
				res.BaselineObservations = ObserveBaseline(snap)
			}
			return res
		}
		res.Status = "error"
		res.Error = epRedactor.redactPath(err.Error())
		return res
	}

	if prev == nil {
		if err := store.SaveBaseline(snap, false, now); err != nil {
			res.Status = "error"
			res.Error = epRedactor.redactPath(fmt.Sprintf("save baseline: %v", err))
			return res
		}
		res.Status = "baseline_created"
		res.BaselineCapturedAt = snap.CapturedAt
		res.BaselineObservations = ObserveBaseline(snap)
		return res
	}

	res.PreviousVersion = prev.Version
	res.BaselineCapturedAt = prev.CapturedAt
	res.Findings = DiffSnapshots(prev, snap, t.FirstPartyHosts)
	if opts.IncludeBaseline {
		res.BaselineObservations = ObserveBaseline(snap)
	}

	if opts.UpdateBaseline {
		if len(res.Findings) == 0 && snapshotsEquivalent(prev, snap) {
			res.Status = "unchanged"
			return res
		}
		if err := store.SaveBaseline(snap, true, now); err != nil {
			res.Status = "error"
			res.Error = epRedactor.redactPath(fmt.Sprintf("update baseline: %v", err))
			return res
		}
		res.Status = "baseline_updated"
		return res
	}

	if len(res.Findings) > 0 || (prev.Version != "" && snap.Version != "" && prev.Version != snap.Version) {
		res.Status = "changed"
	} else {
		res.Status = "unchanged"
	}
	return res
}

func accumulateSummary(sum *Summary, res ClientResult) {
	sum.ClientsDiscovered++
	switch res.Status {
	case "baseline_created":
		sum.BaselinesCreated++
	case "baseline_updated":
		sum.BaselinesUpdated++
	case "changed":
		sum.ClientsChanged++
	case "unchanged":
		sum.ClientsUnchanged++
	case "error":
		sum.Errors++
	}
	for _, f := range res.Findings {
		switch f.Severity {
		case SeverityHigh:
			sum.FindingsHigh++
		case SeverityMedium:
			sum.FindingsMedium++
		case SeverityLow:
			sum.FindingsLow++
		}
	}
	for _, f := range res.BaselineObservations {
		switch f.Severity {
		case SeverityHigh:
			sum.BaselineObsHigh++
		case SeverityMedium:
			sum.BaselineObsMedium++
		case SeverityLow:
			sum.BaselineObsLow++
		}
	}
}

type captureState struct {
	snap          *Snapshot
	ep            *endpointCollector
	notEval       map[string]struct{}
	scratchBuf    []byte
	walked        int
	walkLimitHit  bool
	artCapHit     bool
	unreadable    int
	oversizedJS   int
	oversizedArt  int
	deferredFiles []deferredDiskFile
}

type deferredDiskFile struct {
	diskPath string
	relSlash string
	size     int64
}

func (cs *captureState) addNotEval(note string) {
	if note != "" {
		cs.notEval[cs.ep.redactPath(note)] = struct{}{}
	}
}

func (cs *captureState) recordArtifact(art Artifact) {
	art.Path = cs.ep.redactPath(art.Path)
	if len(cs.snap.Artifacts) >= maxArtifactsPerSnapshot {
		cs.artCapHit = true
		return
	}
	cs.snap.Artifacts[art.Path] = art
}

// CaptureSnapshot inspects a single installed AI client target and builds a
// metadata-only Snapshot without modifying the target or running it.
func CaptureSnapshot(ctx context.Context, t Target, ruleSet *rules.Set, home string, now time.Time) (*Snapshot, error) {
	if ruleSet == nil {
		var err error
		ruleSet, err = rules.Default()
		if err != nil {
			return nil, fmt.Errorf("load secret redaction rules: %w", err)
		}
	}

	ep := newEndpointCollector(ruleSet)
	snap := &Snapshot{
		SchemaVersion: SchemaVersion,
		CapturedAt:    now.UTC().Format(time.RFC3339),
		ClientID:      t.ID,
		DisplayName:   ep.redactPath(t.DisplayName),
		Kind:          t.Kind,
		InstallPath:   ep.redactPath(tildePath(t.Path, home)),
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Artifacts:     map[string]Artifact{},
	}

	cs := &captureState{
		snap:       snap,
		ep:         ep,
		notEval:    map[string]struct{}{},
		scratchBuf: make([]byte, 32*1024),
	}

	switch t.Kind {
	case KindAppBundle:
		if err := inspectAppBundle(ctx, t.ResolvedPath, cs); err != nil {
			return nil, err
		}
	case KindCLIPackage, KindDirectory:
		if err := inspectDirectory(ctx, t.ResolvedPath, cs); err != nil {
			return nil, err
		}
	case KindCLIBinary:
		if err := inspectSingleBinary(ctx, t.ResolvedPath, cs); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported client kind %q", t.Kind)
	}

	// Scan deferred third-party (node_modules/extensions) files only after
	// first-party app code has had priority on the endpoint budget.
	for _, df := range cs.deferredFiles {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if cs.ep.isFull() {
			cs.ep.truncated = true
			break
		}
		if data, err := readRegularBounded(df.diskPath, maxEndpointScanBytes); err == nil {
			cs.ep.scanBytes(data, df.relSlash)
		} else {
			cs.unreadable++
		}
	}

	// Finalize NotEvaluated notes (Rule 5: never silently truncate or swallow).
	if cs.unreadable > 0 {
		cs.addNotEval(fmt.Sprintf("%d unreadable file(s)", cs.unreadable))
	}
	if cs.oversizedJS > 0 {
		cs.addNotEval(fmt.Sprintf("%d oversized text/JS file(s) (>%s)", cs.oversizedJS, humanBytes(maxEndpointScanBytes)))
	}
	if cs.oversizedArt > 0 {
		cs.addNotEval(fmt.Sprintf("%d oversized binary artifact(s) (>%s)", cs.oversizedArt, humanBytes(MaxHashBytes)))
	}
	if cs.walkLimitHit {
		cs.addNotEval(fmt.Sprintf("file walk limit reached (%d files)", maxWalkFiles))
	}
	if cs.artCapHit {
		cs.addNotEval(fmt.Sprintf("artifact tracking limit reached (%d artifacts)", maxArtifactsPerSnapshot))
	}
	if cs.ep.truncated {
		cs.addNotEval(fmt.Sprintf("endpoint tracking limit reached (%d endpoints)", maxEndpointsPerSnapshot))
	}

	// Redact Signature fields before persisting.
	scrubSignature(&snap.Signature, ep)
	snap.Version = truncateRunes(ep.redact(snap.Version), 120)

	snap.Endpoints = ep.sorted()
	snap.Stats.Endpoints = len(snap.Endpoints)
	snap.Stats.PrivacyKeys = len(snap.PlistPrivacy)
	snap.Stats.Entitlements = len(snap.Signature.Entitlements)
	for _, a := range snap.Artifacts {
		snap.Stats.ArtifactsTracked++
		switch a.Kind {
		case "blob":
			if !a.Benign && a.Size >= MinBlobBytes && a.Entropy > HighEntropyThreshold {
				snap.Stats.OpaqueBlobs++
			}
		case "wasm":
			snap.Stats.WasmModules++
		case "native":
			snap.Stats.NativeModules++
		}
	}
	if len(cs.notEval) > 0 {
		snap.NotEvaluated = make([]string, 0, len(cs.notEval))
		for n := range cs.notEval {
			snap.NotEvaluated = append(snap.NotEvaluated, n)
		}
		sort.Strings(snap.NotEvaluated)
	}
	return snap, nil
}

func scrubSignature(sig *SignatureInfo, ep *endpointCollector) {
	sig.Identifier = truncateRunes(ep.redact(sig.Identifier), 200)
	sig.TeamID = truncateRunes(ep.redact(sig.TeamID), 64)
	sig.CDHash = truncateRunes(ep.redact(sig.CDHash), 128)
	for i := range sig.Flags {
		sig.Flags[i] = truncateRunes(ep.redact(sig.Flags[i]), 64)
	}
	if len(sig.Entitlements) > 0 {
		cleaned := make(map[string]string, len(sig.Entitlements))
		for k, v := range sig.Entitlements {
			cleaned[truncateRunes(ep.redact(k), 160)] = truncateRunes(ep.redact(v), 240)
		}
		sig.Entitlements = cleaned
	}
}

// skippedFrameworkDirs are well-known Chromium/Electron runtime frameworks
// directly under Contents/Frameworks/ whose massive internal assets/locales are
// skipped to keep audits fast and low-noise.
var skippedFrameworkDirs = map[string]bool{
	"Electron Framework.framework": true,
	"Chromium Framework.framework": true,
	"Squirrel.framework":           true,
	"ReactiveObjC.framework":       true,
	"Mantle.framework":             true,
}

func inspectAppBundle(ctx context.Context, root string, cs *captureState) error {
	// 1. Info.plist (reject symlinks/FIFOs via readRegularBounded inside readPlistFile)
	plistPath := filepath.Join(root, "Contents", "Info.plist")
	if plist, err := readPlistFile(ctx, plistPath); err == nil {
		shortVer := plist["CFBundleShortVersionString"]
		buildVer := plist["CFBundleVersion"]
		switch {
		case shortVer != "" && buildVer != "" && shortVer != buildVer:
			cs.snap.Version = shortVer + " (" + buildVer + ")"
		case shortVer != "":
			cs.snap.Version = shortVer
		case buildVer != "":
			cs.snap.Version = buildVer
		}
		cs.snap.PlistPrivacy = extractPrivacyKeys(plist, cs.ep.redact)
	} else {
		cs.addNotEval("Info.plist unreadable")
	}

	// 2. macOS codesign entitlements & signature
	sig, note := inspectCodeSignature(ctx, root)
	cs.snap.Signature = sig
	if note != "" {
		cs.addNotEval(note)
	}

	// 3. Walk Contents/ (verify Contents is a real directory, not a symlink)
	contentsDir := filepath.Join(root, "Contents")
	cinfo, err := os.Lstat(contentsDir)
	if err != nil {
		return walkTree(ctx, root, root, false, cs)
	}
	if cinfo.Mode()&os.ModeSymlink != 0 || !cinfo.IsDir() {
		cs.addNotEval("Contents directory is a symlink or non-directory (skipped)")
		return nil
	}
	return walkTree(ctx, root, contentsDir, true, cs)
}

func inspectDirectory(ctx context.Context, root string, cs *captureState) error {
	if raw, err := readRegularBounded(filepath.Join(root, "package.json"), maxPackageJSONBytes); err == nil {
		var pkg struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &pkg) == nil && pkg.Version != "" {
			cs.snap.Version = pkg.Version
		}
	}
	return walkTree(ctx, root, root, false, cs)
}

func walkTree(ctx context.Context, root, startDir string, isAppBundle bool, cs *captureState) error {
	lprojSkipped := 0
	err := filepath.WalkDir(startDir, func(p string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			cs.unreadable++
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)

		if d.IsDir() {
			base := d.Name()
			if !isAppBundle && base == ".git" {
				return filepath.SkipDir
			}
			if isAppBundle {
				// Only skip known Chromium/Electron runtime frameworks directly
				// inside Contents/Frameworks/, never at arbitrary depths.
				if strings.HasPrefix(relSlash, "Contents/Frameworks/") &&
					strings.Count(relSlash, "/") == 2 &&
					skippedFrameworkDirs[base] {
					cs.addNotEval("Electron/Chromium framework internals")
					return filepath.SkipDir
				}
				if strings.HasSuffix(base, ".lproj") {
					lprojSkipped++
					return filepath.SkipDir
				}
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		cs.walked++
		if cs.walked > maxWalkFiles {
			cs.walkLimitHit = true
			return filepath.SkipAll
		}
		cs.snap.Stats.FilesScanned++

		info, err := d.Info()
		if err != nil {
			cs.unreadable++
			return nil
		}

		if strings.HasSuffix(strings.ToLower(d.Name()), ".asar") {
			if err := inspectASARFile(ctx, p, relSlash, cs); err != nil {
				return err
			}
			return nil
		}

		measure, oversized := shouldMeasureArtifact(relSlash, info.Size())
		if oversized {
			cs.oversizedArt++
		} else if measure {
			if art, ok, err := inspectDiskArtifact(p, relSlash, cs.scratchBuf); err == nil && ok {
				cs.recordArtifact(art)
			} else if err != nil {
				cs.unreadable++
			}
		}

		if isEndpointScanCandidate(relSlash) {
			if info.Size() > maxEndpointScanBytes {
				cs.oversizedJS++
				return nil
			}
			if cs.ep.isFull() {
				cs.ep.truncated = true
				return nil
			}
			if isThirdPartySubpath(relSlash) {
				cs.deferredFiles = append(cs.deferredFiles, deferredDiskFile{
					diskPath: p,
					relSlash: relSlash,
					size:     info.Size(),
				})
				return nil
			}
			if data, err := readRegularBounded(p, maxEndpointScanBytes); err == nil {
				cs.ep.scanBytes(data, relSlash)
			} else {
				cs.unreadable++
			}
		}
		return nil
	})
	if lprojSkipped > 0 {
		cs.addNotEval(fmt.Sprintf("%d macOS localization (.lproj) folder(s)", lprojSkipped))
	}
	return err
}

func isThirdPartySubpath(relSlash string) bool {
	return strings.Contains(relSlash, "/node_modules/") ||
		strings.HasPrefix(relSlash, "node_modules/") ||
		strings.Contains(relSlash, "/extensions/")
}

func inspectSingleBinary(ctx context.Context, binPath string, cs *captureState) error {
	sig, note := inspectCodeSignature(ctx, binPath)
	cs.snap.Signature = sig
	if note != "" {
		cs.addNotEval(note)
	}

	f, err := os.Open(binPath)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	cs.snap.Stats.FilesScanned = 1

	m, err := measureReaderBuf(io.LimitReader(f, MaxHashBytes), cs.scratchBuf)
	if err != nil {
		return err
	}
	if info.Size() > MaxHashBytes {
		cs.addNotEval(fmt.Sprintf("binary hash truncated at %s", humanBytes(MaxHashBytes)))
	}
	base := cs.ep.redactPath(filepath.Base(binPath))
	cs.snap.Version = "sha256:" + shortHash(m.SHA256)
	cs.recordArtifact(Artifact{
		Path:    base,
		SHA256:  m.SHA256,
		Size:    info.Size(),
		Kind:    "binary",
		Entropy: m.Entropy,
		Magic:   m.Magic,
	})

	// Stream bounded printable ASCII runs in 1 MiB chunks so a large CLI binary
	// never spikes peak RSS. For oversized binaries (>32 MB, such as Bun/Node SEA
	// executables that append their JS bundle at the end), scan both the head
	// (16 MB) and the tail (32 MB) so embedded JS endpoints are captured.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		cs.addNotEval("binary endpoint scan failed (seek error)")
		return nil
	}
	if info.Size() <= maxBinaryScanBytes {
		if err := scanBinaryEndpoints(ctx, io.LimitReader(f, maxBinaryScanBytes), base, cs.ep); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			cs.addNotEval("binary endpoint scan failed (read error)")
		}
		return nil
	}

	const headCap int64 = 16 << 20
	if err := scanBinaryEndpoints(ctx, io.LimitReader(f, headCap), base, cs.ep); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cs.addNotEval("binary endpoint scan failed (head read error)")
	}
	tailOffset := info.Size() - maxBinaryScanBytes
	if tailOffset < headCap {
		tailOffset = headCap
	}
	if tailOffset < info.Size() {
		if _, err := f.Seek(tailOffset, io.SeekStart); err != nil {
			cs.addNotEval("binary endpoint scan failed (tail seek error)")
		} else if err := scanBinaryEndpoints(ctx, io.LimitReader(f, info.Size()-tailOffset), base, cs.ep); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			cs.addNotEval("binary endpoint scan failed (tail read error)")
		}
	}
	if tailOffset > headCap {
		cs.addNotEval(fmt.Sprintf("binary endpoint scan sampled head %s + tail %s", humanBytes(headCap), humanBytes(maxBinaryScanBytes)))
	}
	return nil
}

// scanBinaryEndpoints streams a binary in 1 MiB chunks with a small tail
// overlap, converting non-printable bytes to newlines in place so URL/path
// scanning uses constant memory.
func scanBinaryEndpoints(ctx context.Context, r io.Reader, source string, ep *endpointCollector) error {
	buf := make([]byte, endpointChunkBytes)
	var carry []byte
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if ep.isFull() {
			ep.truncated = true
			return nil
		}
		n, err := r.Read(buf)
		if n > 0 {
			combined := make([]byte, len(carry)+n)
			copy(combined, carry)
			copy(combined[len(carry):], buf[:n])
			// Replace non-printable bytes with '\n' so regexes only see ASCII runs.
			for i, b := range combined {
				if b < 0x20 || b > 0x7e {
					combined[i] = '\n'
				}
			}
			ep.scanBinaryBytes(combined, source)
			if len(combined) > endpointChunkOverlap {
				carry = append(carry[:0], combined[len(combined)-endpointChunkOverlap:]...)
			} else {
				carry = append(carry[:0], combined...)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func inspectASARFile(ctx context.Context, filePath, relSlash string, cs *captureState) error {
	cs.snap.Stats.ASARFiles++

	ar, err := OpenASAR(filePath)
	if err != nil {
		cs.addNotEval(fmt.Sprintf("asar parse failed for %s (%v)", relSlash, err))
		return nil
	}
	defer ar.Close()

	if ar.BadNames > 0 {
		cs.addNotEval(fmt.Sprintf("%d invalid/traversal entry name(s) skipped in %s", ar.BadNames, relSlash))
	}

	asarPrefix := relSlash + ":"
	var bytesRead int64
	budgetHit := false
	var deferredASAR []ASAREntry

	scanASAREntryEndpoints := func(entry ASAREntry, virtualPath string) {
		if entry.Size > maxEndpointScanBytes {
			cs.oversizedJS++
			return
		}
		if cs.ep.isFull() {
			cs.ep.truncated = true
			return
		}
		if bytesRead+entry.Size > asarMaxTotalReadBytes {
			budgetHit = true
			return
		}
		sr, err := ar.OpenEntry(entry)
		if err != nil {
			cs.unreadable++
			return
		}
		data := make([]byte, entry.Size)
		if _, err := io.ReadFull(sr, data); err != nil {
			cs.unreadable++
			return
		}
		bytesRead += entry.Size
		cs.ep.scanBytes(data, virtualPath)
	}

	for _, entry := range ar.Entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if entry.Unpacked || entry.Link != "" {
			continue
		}
		cs.walked++
		if cs.walked > maxWalkFiles {
			cs.walkLimitHit = true
			break
		}
		cs.snap.Stats.FilesScanned++
		virtualPath := asarPrefix + entry.Path

		measure, oversized := shouldMeasureArtifact(entry.Path, entry.Size)
		if oversized {
			cs.oversizedArt++
		} else if measure {
			if bytesRead+entry.Size > asarMaxTotalReadBytes {
				budgetHit = true
			} else if sr, err := ar.OpenEntry(entry); err != nil {
				cs.unreadable++
			} else if m, err := measureReaderBuf(sr, cs.scratchBuf); err != nil {
				cs.unreadable++
			} else {
				bytesRead += entry.Size
				if art, ok := classifyArtifact(virtualPath, entry.Path, true, m); ok {
					cs.recordArtifact(art)
				}
			}
		}

		if isEndpointScanCandidate(entry.Path) {
			if isThirdPartySubpath(entry.Path) {
				deferredASAR = append(deferredASAR, entry)
			} else {
				scanASAREntryEndpoints(entry, virtualPath)
			}
		}
	}

	for _, entry := range deferredASAR {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if cs.ep.isFull() {
			cs.ep.truncated = true
			break
		}
		if budgetHit {
			break
		}
		scanASAREntryEndpoints(entry, asarPrefix+entry.Path)
	}

	if budgetHit {
		cs.addNotEval(fmt.Sprintf("asar read budget reached (%s) in %s", humanBytes(asarMaxTotalReadBytes), relSlash))
	}
	return nil
}

func inspectDiskArtifact(filePath, relSlash string, scratch []byte) (Artifact, bool, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return Artifact{}, false, err
	}
	defer f.Close()
	m, err := measureReaderBuf(io.LimitReader(f, MaxHashBytes), scratch)
	if err != nil {
		return Artifact{}, false, err
	}
	art, ok := classifyArtifact(relSlash, relSlash, false, m)
	return art, ok, nil
}

func tildePath(p, home string) string {
	if home == "" || p == "" {
		return p
	}
	if p == home {
		return "~"
	}
	prefix := home + string(filepath.Separator)
	if strings.HasPrefix(p, prefix) {
		return "~" + p[len(home):]
	}
	return p
}
