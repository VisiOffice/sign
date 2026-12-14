package audit

import (
	"errors"
	"sync"
	"testing"

	"github.com/VisiOffice/sign/internal/store"
	"github.com/VisiOffice/sign/internal/store/storetest"
)

func TestSQLChain(t *testing.T) {
	storetest.Each(t, func(t *testing.T, db *store.DB) {
		ctx := t.Context()
		now := store.Now()
		for _, item := range []struct {
			sql  string
			args []any
		}{
			{"INSERT INTO organizations (id,name,slug,created_at) VALUES ('org','Org','org',?)", []any{now}},
			{"INSERT INTO documents (id,org_id,title,source_kind,created_by,created_at) VALUES ('doc','org','Doc','pdf','sender',?)", []any{now}},
			{"INSERT INTO document_versions (id,document_id,blob_key,sha256,page_count,page_sizes,created_at) VALUES ('v','doc','key',?,1,'[]',?)", []any{GenesisHash("document").String(), now}},
			{"INSERT INTO envelopes (id,org_id,document_id,document_version_id,created_by,title,created_at,updated_at) VALUES ('env','org','doc','v','sender','Doc',?,?)", []any{now, now}},
		} {
			if _, err := db.ExecContext(ctx, item.sql, item.args...); err != nil {
				t.Fatal(err)
			}
		}
		s := NewSQLStore(db)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range 50 {
			wg.Go(func() {
				<-start
				_, err := Append(ctx, s, "env", Event{Action: ActionSignerViewed, Actor: Actor{Kind: ActorSigner}, Metadata: map[string]any{"ordinal": i, "roles": []string{}, "nested": map[string]any(nil)}})
				if err != nil {
					t.Error(err)
				}
			})
		}
		close(start)
		wg.Wait()
		if t.Failed() {
			return
		}
		mutations := []string{"UPDATE audit_events SET seq=seq WHERE seq=10", "DELETE FROM audit_events WHERE seq=10"}
		if db.Dialect() == store.SQLite {
			mutations = append(mutations, "INSERT OR REPLACE INTO audit_events SELECT * FROM audit_events WHERE seq=10")
		} else {
			mutations = append(mutations, "TRUNCATE audit_events")
		}
		for _, q := range mutations {
			if _, err := db.ExecContext(ctx, q); err == nil {
				t.Errorf("%s succeeded", q)
			}
		}
		cancel := errors.New("cancel append")
		if err := s.AppendLocked(ctx, "env", func(*Event) (Event, error) { return Event{}, cancel }); !errors.Is(err, cancel) {
			t.Fatal(err)
		}
		events, err := s.List(ctx, "env")
		if err != nil || len(events) != 50 {
			t.Fatalf("list: %d, %v", len(events), err)
		}
		if err := Verify(events); err != nil {
			t.Fatal(err)
		}
	})
}
