package importer

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
)

var streams = []string{"organizations", "users", "envelopes", "audit", "templates", "api_keys", "webhooks"}
var pdfName = regexp.MustCompile(`^files/[0-9a-f]{64}\.pdf$`)

//go:embed schema.json
var schema []byte

const (
	maxLine  = 16 << 20
	maxTotal = 64 << 30
)

type issues []error

func (p *issues) add(format string, args ...any) { *p = append(*p, fmt.Errorf(format, args...)) }

func (e *Export) Close() error { return os.RemoveAll(e.dir) }

// Read snapshots the input and checks its inventory, hashes, records and relationships before
// the caller opens a destination. Error locations never include the contents of a record.
func Read(ctx context.Context, path string) (*Export, error) {
	dir, err := os.MkdirTemp("", "visisign-import-")
	if err != nil {
		return nil, err
	}
	e := &Export{dir: dir, events: make(map[string][]json.RawMessage)}
	if err = e.read(ctx, path); err != nil {
		e.Close()
		return nil, err
	}
	return e, nil
}

func validFile(name string) bool {
	return name == "manifest.json" || pdfName.MatchString(name) || strings.HasSuffix(name, ".jsonl") && slices.Contains(streams, strings.TrimSuffix(name, ".jsonl"))
}

func (e *Export) read(ctx context.Context, path string) error {
	if err := os.Mkdir(filepath.Join(e.dir, "files"), 0700); err != nil {
		return err
	}
	hashes := map[string]string{}
	var total int64
	var problems issues
	receive := func(name string, r io.Reader, size int64) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !validFile(name) {
			return errors.New("unexpected export file name")
		}
		if _, ok := hashes[name]; ok {
			return errors.New("duplicate export file")
		}
		if size < 0 || size > maxTotal-total || name == "manifest.json" && size > maxLine {
			return errors.New("export exceeds size limit")
		}
		total += size
		f, err := os.OpenFile(filepath.Join(e.dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, size+1))
		cerr := f.Close()
		if err != nil || cerr != nil || n != size {
			return errors.New("could not snapshot export file")
		}
		hashes[name] = hex.EncodeToString(h.Sum(nil))
		return nil
	}
	if err := walkInput(path, receive); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(e.dir, "manifest.json"))
	if err != nil {
		return errors.New("missing manifest.json")
	}
	validators, err := recordSchemas()
	if err != nil {
		return err
	}
	if err := decode(b, validators["manifest"], &e.manifest); err != nil {
		return fmt.Errorf("manifest.json: %w", err)
	}
	delete(hashes, "manifest.json")
	for name, h := range hashes {
		if e.manifest.Files[name] != h {
			problems.add("%s: checksum mismatch or missing inventory entry", name)
		}
		if pdfName.MatchString(name) && name != "files/"+h+".pdf" {
			problems.add("%s: content does not match its name", name)
		}
	}
	for name := range e.manifest.Files {
		if _, ok := hashes[name]; !ok {
			if validFile(name) && name != "manifest.json" {
				problems.add("%s: absent from export", name)
				continue
			}
			problems.add("manifest lists an invalid file name")
		}
	}
	for _, s := range streams {
		name := s + ".jsonl"
		f, err := os.Open(filepath.Join(e.dir, name))
		if err != nil {
			problems.add("%s: missing stream", name)
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 65536), maxLine)
		count := 0
		for scanner.Scan() {
			count++
			if err := ctx.Err(); err != nil {
				f.Close()
				return err
			}
			raw := scanner.Bytes()
			v := validators[s]
			switch s {
			case "organizations":
				err = readRecord(raw, v, &e.orgs)
			case "users":
				err = readRecord(raw, v, &e.users)
			case "envelopes":
				err = readRecord(raw, v, &e.envelopes)
			case "templates":
				err = readRecord(raw, v, &e.templates)
			case "api_keys":
				err = readRecord(raw, v, &e.keys)
			case "webhooks":
				err = readRecord(raw, v, &e.hooks)
			case "audit":
				var a oldEvent
				err = decode(raw, v, &a)
				if err == nil {
					e.events[a.Envelope] = append(e.events[a.Envelope], bytes.Clone(raw))
				}
			}
			if err != nil {
				problems.add("%s line %d: %v", name, count, err)
			}
		}
		f.Close()
		if err := scanner.Err(); err != nil {
			problems.add("%s: reading stream: %v", name, err)
		}
		if e.manifest.Counts[s] != count {
			problems.add("%s: expected %d records, read %d", name, e.manifest.Counts[s], count)
		}
	}
	e.validate(&problems)
	return errors.Join(problems...)
}

// The same resolved contract is reused for directory and archive inputs.
type recordSchema struct {
	whole    *jsonschema.Resolved
	props    map[string]*jsonschema.Resolved
	required []string
}

var recordSchemas = sync.OnceValues(func() (map[string]recordSchema, error) {
	var root jsonschema.Schema
	if err := json.Unmarshal(schema, &root); err != nil {
		return nil, err
	}
	schemas := map[string]recordSchema{}
	for _, name := range append(slices.Clone(streams), "manifest") {
		def := root.Defs[name]
		rs := recordSchema{props: map[string]*jsonschema.Resolved{}, required: def.Required}
		whole := jsonschema.Schema{Ref: "#/$defs/" + name, Defs: root.Defs}
		var err error
		rs.whole, err = whole.Resolve(nil)
		if err != nil {
			return nil, err
		}
		for prop := range def.Properties {
			part := jsonschema.Schema{Ref: "#/$defs/" + name + "/properties/" + prop, Defs: root.Defs}
			rs.props[prop], err = part.Resolve(nil)
			if err != nil {
				return nil, err
			}
		}
		schemas[name] = rs
	}
	return schemas, nil
})

func readRecord[T any](raw []byte, v recordSchema, records *[]T) error {
	var x T
	if err := decode(raw, v, &x); err != nil {
		return err
	}
	*records = append(*records, x)
	return nil
}

func decode(raw []byte, v recordSchema, dest any) error {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return errors.New("invalid UTF-8 JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := uniqueKeys(d); err != nil {
		return err
	}
	// Preserve any legal JSON number in opaque evidence, including exponents outside float64.
	data := raw
	if _, ok := dest.(*oldEvent); ok {
		var event map[string]json.RawMessage
		if json.Unmarshal(raw, &event) != nil || event == nil {
			return errors.New("expected an audit object")
		}
		for _, key := range []string{"actor", "event"} {
			if _, ok := event[key]; ok {
				event[key] = json.RawMessage("null")
			}
		}
		data, _ = json.Marshal(event)
	}
	var instance map[string]any
	if json.Unmarshal(data, &instance) != nil || instance == nil {
		return errors.New("expected a JSON record with supported field values")
	}
	if containsNUL(instance) {
		return errors.New("NUL in a record string")
	}
	if v.whole.Validate(instance) != nil {
		// The validator's native error can quote a secret value or unrecognized property name.
		// Validate top-level properties separately so the operator can fix all affected fields.
		var problems []string
		for _, name := range v.required {
			if _, ok := instance[name]; !ok {
				problems = append(problems, "missing "+name)
			}
		}
		unknown := false
		for name, value := range instance {
			prop, ok := v.props[name]
			if !ok {
				unknown = true
				continue
			}
			if prop.Validate(value) != nil {
				problems = append(problems, "invalid "+name)
			}
		}
		if unknown {
			problems = append(problems, "unknown property")
		}
		slices.Sort(problems)
		return fmt.Errorf("schema: %s", strings.Join(problems, ", "))
	}
	if json.Unmarshal(raw, dest) != nil {
		return errors.New("invalid timestamp or field value")
	}
	return nil
}

func containsNUL(value any) bool {
	switch x := value.(type) {
	case string:
		return strings.ContainsRune(x, 0)
	case map[string]any:
		for k, v := range x {
			if strings.ContainsRune(k, 0) || containsNUL(v) {
				return true
			}
		}
	case []any:
		for _, v := range x {
			if containsNUL(v) {
				return true
			}
		}
	}
	return false
}

// Walk one already syntax-checked JSON value. Duplicate properties make a digest or identity ambiguous.
func uniqueKeys(d *json.Decoder) error {
	t, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			k, err := d.Token()
			if err != nil {
				return err
			}
			key := k.(string)
			if seen[key] {
				return errors.New("duplicate JSON property")
			}
			seen[key] = true
		}
		if err := uniqueKeys(d); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}

func walkInput(path string, receive func(string, io.Reader, int64) error) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		root, err := os.OpenRoot(path)
		if err != nil {
			return err
		}
		defer root.Close()
		return fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
			if err != nil {
				return errors.New("cannot read export directory")
			}
			if d.IsDir() && (name == "." || name == "files") {
				return nil
			}
			if !d.Type().IsRegular() || !validFile(name) {
				return errors.New("unexpected directory entry or non-regular file")
			}
			f, err := root.Open(name)
			if err != nil {
				return err
			}
			defer f.Close()
			st, err := f.Stat()
			if err != nil {
				return err
			}
			return receive(name, f, st.Size())
		})
	}
	if !info.Mode().IsRegular() {
		return errors.New("export must be a directory or regular tar.gz")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return errors.New("invalid gzip header")
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errors.New("invalid tar stream")
		}
		name := strings.TrimPrefix(h.Name, "./")
		if h.Typeflag == tar.TypeDir && (name == "" || name == "." || strings.TrimSuffix(name, "/") == "files") {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return errors.New("tar entry must be a regular file")
		}
		if err := receive(name, tr, h.Size); err != nil {
			return err
		}
	}
	// Consume the gzip checksum and conventional zero padding after the tar end marker.
	var pad [32768]byte
	for totalPadding := 0; totalPadding <= 1<<20; {
		n, err := gz.Read(pad[:])
		totalPadding += n
		if len(bytes.Trim(pad[:n], "\x00")) != 0 {
			return errors.New("unexpected data after tar end")
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("invalid gzip trailer")
		}
	}
	return errors.New("excessive padding after tar end")
}
