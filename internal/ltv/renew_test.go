package ltv

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VisiOffice/sign/internal/actor"
	"github.com/VisiOffice/sign/internal/audit"
	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/config"
	"github.com/VisiOffice/sign/internal/envelope"
	"github.com/VisiOffice/sign/internal/finalize"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/pdfsign/seal"
	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
	"github.com/digitorus/timestamp"
	"github.com/go-pdf/fpdf"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type identity struct {
	*x509.Certificate
	key *ecdsa.PrivateKey
}

func issue(t *testing.T, parent identity, template *x509.Certificate) identity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	if parent.Certificate == nil {
		parent = identity{template, key}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.Certificate, &key.PublicKey, parent.key)
	check(t, err)
	cert, err := x509.ParseCertificate(der)
	check(t, err)
	return identity{cert, key}
}

// Rotate from a two-day TSA to a two-year TSA under the same generated root.
func sealedFixture(t *testing.T) (config.Config, []byte, []byte, *atomic.Int32) {
	t.Helper()
	now := store.Now().Truncate(time.Second)
	var calls atomic.Int32
	var active atomic.Pointer[identity]
	var crl []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/crl" {
			w.Write(crl)
			return
		}
		if r.URL.Path != "/tsa" {
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "request", 400)
			return
		}
		q, err := timestamp.ParseRequest(body)
		if err != nil {
			http.Error(w, "request", 400)
			return
		}
		ts := timestamp.Timestamp{HashAlgorithm: q.HashAlgorithm, HashedMessage: q.HashedMessage, Nonce: q.Nonce, Time: now, Policy: asn1.ObjectIdentifier{1, 2, 3, 4}, AddTSACertificate: true}
		id := active.Load()
		der, err := ts.CreateResponse(id.Certificate, id.key)
		if err != nil {
			http.Error(w, "issuance", 500)
			return
		}
		w.Write(der)
	}))
	t.Cleanup(srv.Close)
	template := func(n int64, name string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(3, 0, 0), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	}
	ca := template(1, "Root")
	ca.IsCA = true
	ca.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	root := issue(t, identity{}, ca)
	var err error
	crl, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour)}, root.Certificate, root.key)
	check(t, err)
	leaf := template(2, "Signer")
	leaf.CRLDistributionPoints = []string{srv.URL + "/crl"}
	signer := issue(t, root, leaf)
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	check(t, err)
	tsa := template(3, "Old TSA")
	tsa.CRLDistributionPoints = leaf.CRLDistributionPoints
	tsa.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: eku}}
	tsa.NotAfter = now.Add(48 * time.Hour)
	old := issue(t, root, tsa)
	active.Store(&old)
	roots := x509.NewCertPool()
	roots.AddCert(root.Certificate)
	p := fpdf.New("P", "pt", "Letter", "")
	p.AddPage()
	var buf bytes.Buffer
	check(t, p.Output(&buf))
	upload := bytes.Clone(buf.Bytes())
	opts := seal.Options{Signer: signer.key, Chain: []*x509.Certificate{signer.Certificate}, Level: seal.BLTA, Roots: roots, TSAURL: srv.URL + "/tsa"}
	pdf, _, err := seal.Seal(t.Context(), upload, opts)
	check(t, err)
	tsa.SerialNumber = big.NewInt(4)
	tsa.NotAfter = now.AddDate(2, 0, 0)
	newTSA := issue(t, root, tsa)
	active.Store(&newTSA)
	cfg := config.Default()
	cfg.Seal.TSAURL = srv.URL + "/tsa"
	cfg.LTV.Enabled = true
	cfg.Seal.Cert = filepath.Join(t.TempDir(), "chain.pem")
	buf.Reset()
	for _, cert := range []*x509.Certificate{signer.Certificate, root.Certificate} {
		check(t, pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}
	check(t, os.WriteFile(cfg.Seal.Cert, buf.Bytes(), 0600))
	cfg.Seal.Key = filepath.Join(t.TempDir(), "signer.pem")
	cfg.Seal.Level = string(seal.BLTA)
	privateKey, err := x509.MarshalPKCS8PrivateKey(signer.key)
	check(t, err)
	check(t, os.WriteFile(cfg.Seal.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}), 0600))
	return cfg, upload, pdf, &calls
}

type lostLockReply struct {
	blob.Store
	failed atomic.Bool
}

func (b *lostLockReply) Lock(ctx context.Context, key string) error {
	if err := b.Store.Lock(ctx, key); err != nil {
		return err
	}
	if b.failed.CompareAndSwap(false, true) {
		return errors.New("simulated lost lock reply")
	}
	return nil
}

func TestRenewalJob(t *testing.T) {
	cfg, upload, pdf, calls := sealedFixture(t)
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		now := store.Now()
		dir := t.TempDir()
		disk, err := blob.NewDisk(dir)
		check(t, err)
		backend := &lostLockReply{Store: disk}
		s := New(db, backend, cfg)
		exec := func(query string, args ...any) {
			t.Helper()
			_, err := db.ExecContext(ctx, query, args...)
			check(t, err)
		}
		count := func(q string, want int, args ...any) {
			t.Helper()
			var n int
			check(t, db.QueryRowContext(ctx, q, args...).Scan(&n))
			if n != want {
				t.Fatalf("%s: got %d, want %d", q, n, want)
			}
		}
		exec("INSERT INTO organizations(id,name,slug,created_at) VALUES ('org','Org','org',?)", now)
		exec("INSERT INTO documents(id,org_id,title,source_kind,created_by,created_at) VALUES ('doc','org','A','pdf','u',?)", now)
		exec("INSERT INTO document_versions(id,document_id,blob_key,sha256,page_count,page_sizes,created_at) VALUES ('v','doc','uploaded',?,1,'[]',?)", digest(upload), now)
		exec("INSERT INTO blobs(id,backend,key,sha256,size,created_at) VALUES ('upload','disk','uploaded',?,?,?)", digest(upload), len(upload), now)
		const key = "originals/due.pdf"
		for _, id := range []string{"due", "deleted"} {
			exec("INSERT INTO envelopes(id,org_id,document_id,document_version_id,created_by,title,status,created_at,updated_at) VALUES (?,'org','doc','v','u','A','completed',?,?)", id, now, now)
			k := "originals/" + id + ".pdf"
			info, err := disk.Put(ctx, k, bytes.NewReader(pdf), "application/pdf")
			check(t, err)
			check(t, disk.Lock(ctx, k))
			exec("INSERT INTO blobs(id,backend,key,sha256,size,created_at,locked_at) VALUES (?,'disk',?,?,?,?,?)", id, k, info.SHA256, info.Size, now, now)
			exec("INSERT INTO finished_files(envelope_id,filename,blob_key,sha256) VALUES (?,'signed.pdf',?,?)", id, k, info.SHA256)
			exec("INSERT INTO ltv_documents(envelope_id,legacy) VALUES (?,TRUE)", id)
		}
		// Finalize a new envelope with the rotated TSA. Its real expiry should
		// keep it out of the first tick, even when the service starts later.
		_, err = disk.Put(ctx, "uploaded", bytes.NewReader(upload), "application/pdf")
		check(t, err)
		exec("INSERT INTO envelopes(id,org_id,document_id,document_version_id,created_by,title,status,created_at,updated_at,sent_at) VALUES ('later','org','doc','v','u','A','sent',?,?,?)", now, now, now)
		exec("INSERT INTO signers(id,envelope_id,name,email,order_index,status) VALUES ('p','later','Signer','p@example.test',1,'waiting')")
		exec("INSERT INTO fields(id,envelope_id,signer_id,type,page,x,y,width,height,required) VALUES ('signature','later','p','signature',1,.1,.2,.5,.1,TRUE)")
		check(t, envelope.New(db, disk).MarkSigned(ctx, "later", "p", "Agreed", envelope.Submission{ID: "signature", Value: "Signer"}))
		fq := jobs.New(db, jobs.Options{PollInterval: 10 * time.Millisecond})
		check(t, finalize.New(db, disk, cfg).Register(fq))
		jid := "envelope.finalize:later"
		check(t, fq.Start(ctx))
		t.Cleanup(func() { check(t, fq.Stop(context.Background())) })
		finishBy := time.Now().Add(time.Minute)
		for {
			state, err := jobs.Get(ctx, db, jid)
			check(t, err)
			if state.DoneAt != nil {
				break
			}
			if state.DeadAt != nil || time.Now().After(finishBy) {
				t.Fatalf("finalizing test envelope: %+v", state)
			}
			time.Sleep(10 * time.Millisecond)
		}
		check(t, fq.Stop(context.Background()))
		count("SELECT count(*) FROM ltv_documents WHERE envelope_id='later' AND imprint_bits=256 AND expires_at>?", 1, now.AddDate(1, 0, 0))
		exec("UPDATE envelopes SET deleted_at=? WHERE id='deleted'", now)
		a := actor.Actor{UserID: "sender", OrgID: "org", Via: actor.ViaSession}
		if _, err := s.Latest(ctx, a, "due"); !errors.Is(err, store.ErrNotFound) {
			t.Fatal(err)
		}
		q := jobs.New(db, jobs.Options{PollInterval: 10 * time.Millisecond, BaseBackoff: 15 * time.Millisecond})
		check(t, s.Register(q))
		check(t, s.Start(ctx))
		check(t, s.Start(ctx))
		count("SELECT count(*) FROM jobs WHERE kind=?", 1, tickKind)
		before := calls.Load()
		check(t, q.Start(ctx))
		t.Cleanup(func() { check(t, q.Stop(context.Background())) })
		var v Version
		deadline := time.Now().Add(time.Minute)
		for time.Now().Before(deadline) {
			v, err = s.Latest(ctx, a, "due")
			if err == nil {
				break
			}
			if !errors.Is(err, store.ErrNotFound) {
				t.Fatal(err)
			}
			time.Sleep(10 * time.Millisecond)
		}
		check(t, err)
		if v.Sequence != 1 || v.NextRenewalDue.Before(now.Add(300*24*time.Hour)) || calls.Load()-before != 2 {
			t.Fatalf("unexpected rotated version: %+v, timestamp requests %d", v, calls.Load()-before)
		}
		check(t, q.Stop(context.Background()))
		count("SELECT count(*) FROM jobs WHERE kind=? AND attempts=2 AND done_at IS NOT NULL", 1, renewKind)
		count("SELECT count(*) FROM jobs WHERE kind=?", 1, renewKind)
		count("SELECT count(*) FROM jobs WHERE kind=? AND run_at>?", 1, tickKind, now.Add(23*time.Hour))
		data, err := v.Bytes(ctx)
		check(t, err)
		if !bytes.HasPrefix(data, pdf) || bytes.Count(data, []byte("/Type/DocTimeStamp")) != bytes.Count(pdf, []byte("/Type/DocTimeStamp"))+1 {
			t.Fatal("archive revision lost predecessor or timestamp")
		}
		original, err := blob.ReadAll(ctx, disk, key, digest(pdf))
		check(t, err)
		if !bytes.Equal(original, pdf) || !errors.Is(disk.Delete(ctx, key), blob.ErrLocked) || !errors.Is(disk.Delete(ctx, v.key), blob.ErrLocked) {
			t.Fatal("expected exact original and two locked blobs")
		}
		events, err := audit.NewSQLStore(db).List(ctx, "due")
		check(t, err)
		if len(events) != 1 || events[0].Action != audit.ActionTimestampRenewed || events[0].Metadata["previous_sha256"] != digest(pdf) || events[0].Metadata["sha256"] != v.SHA256 {
			t.Fatal("wrong audit trail", events)
		}
		count("SELECT count(*) FROM ltv_versions WHERE previous_blob_key=? AND sha256=?", 1, key, v.SHA256)
		count("SELECT count(*) FROM ltv_pending", 0)
		if _, err := db.ExecContext(ctx, "UPDATE ltv_versions SET sequence=2"); err == nil {
			t.Fatal("modified immutable archive history")
		}
		for _, a := range []actor.Actor{{Via: actor.ViaSession, OrgID: "other", UserID: "sender"}, {OrgID: "org"}} {
			if _, err := s.Latest(ctx, a, "due"); !errors.Is(err, store.ErrNotFound) {
				t.Fatal("archive visible to another caller")
			}
		}
		var replay jobs.Job
		var payload string
		check(t, db.QueryRowContext(ctx, "SELECT id,payload FROM jobs WHERE kind=?", renewKind).Scan(&replay.ID, &payload))
		replay.Payload = json.RawMessage(payload)
		check(t, s.renewJob(ctx, replay))
		count("SELECT count(*) FROM ltv_versions", 1)
		runNext := func(policy config.LTV) {
			t.Helper()
			nextConfig := cfg
			nextConfig.LTV = policy
			worker := New(db, backend, nextConfig)
			var tick, job jobs.Job
			check(t, db.QueryRowContext(ctx, "SELECT job_id FROM ltv_schedule WHERE singleton=1").Scan(&tick.ID))
			check(t, worker.tick(ctx, tick))
			check(t, worker.tick(ctx, tick))
			check(t, db.QueryRowContext(ctx, "SELECT j.id,j.payload FROM jobs j JOIN ltv_documents d ON d.job_id=j.id WHERE d.envelope_id='due'").Scan(&job.ID, &payload))
			job.Payload = json.RawMessage(payload)
			check(t, worker.renewJob(ctx, job))
		}
		// A wider window makes the new TSA due, but the authority is still
		// issuing with the identical certificate and imprint.
		early := cfg.LTV
		early.RenewalWindow = 3 * 365 * 24 * time.Hour
		runNext(early)
		count("SELECT count(*) FROM ltv_versions", 1)
		// A stronger imprint does advance protection even with the same TSA.
		stronger := cfg.LTV
		stronger.ImprintHash = "sha512"
		runNext(stronger)
		next, err := s.Latest(ctx, a, "due")
		check(t, err)
		extended, err := next.Bytes(ctx)
		check(t, err)
		if next.Sequence != 2 || !bytes.HasPrefix(extended, data) {
			t.Fatal("second renewal did not extend first")
		}
		count("SELECT count(*) FROM ltv_versions WHERE previous_blob_key=? AND sequence=2", 1, v.key)
		// Simulate bit rot outside the write-once storage interface.
		path := filepath.Join(dir, next.key)
		check(t, os.Chmod(path, 0600))
		check(t, os.WriteFile(path, []byte("broken"), 0600))
		if b, err := next.Bytes(ctx); b != nil || !errors.Is(err, blob.ErrIntegrity) {
			t.Fatal("served corrupt archive bytes")
		}
	})
}

func TestScheduleOff(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		for _, noTSA := range []bool{false, true} {
			cfg := config.Default()
			cfg.LTV.Enabled = noTSA
			if !noTSA {
				cfg.Seal.TSAURL = "https://tsa.example.test/"
			}
			s := New(db, nil, cfg)
			q := jobs.New(db, jobs.Options{})
			check(t, s.Register(q))
			check(t, q.Register(tickKind, func(context.Context, jobs.Job) error { return nil }))
			check(t, s.Start(t.Context()))
			var count int
			check(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM jobs").Scan(&count))
			if count != 0 {
				t.Fatal("seeded a disabled renewal schedule")
			}
		}
	})
}
