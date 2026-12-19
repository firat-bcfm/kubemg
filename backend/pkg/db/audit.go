package db

import (
	"context"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
)

// AuditFilter narrows an audit query. Zero-valued fields are not applied, so
// the empty filter is "everything, newest first".
type AuditFilter struct {
	UserID    uint
	ClusterID uint
	Verb      string
	// Verbs narrows to a set of verbs. It is separate from Verb rather than
	// replacing it because the two are asked differently: a single verb is one
	// equality test, and a set is what a badge multi-select produces. Both may be
	// supplied, and both are applied.
	Verbs     []string
	Namespace string
	// Status keeps one exact HTTP status. A 403 is the row an auditor looks for by
	// name, which FailedOnly's "anything that went wrong" does not isolate.
	Status int
	// Streaming, when set, keeps only the long-lived calls.
	Streaming bool
	// FailedOnly keeps refusals and errors — the rows an auditor looks at first.
	FailedOnly bool
	Since      *time.Time
	Until      *time.Time
	// Search matches the path, the username, the resource, the namespace or the
	// object's name — the last being the only way to find a create by what it
	// made, since a create's path names the collection.
	Search string
	// Resource and Name keep the calls that addressed one object, exactly —
	// unlike Search, which matches a fragment anywhere.
	Resource string
	Name     string
	// SucceededOnly keeps the calls the API server accepted: no error and a
	// status below 400. A refused write changed nothing.
	SucceededOnly bool
	// Via keeps the calls made through one surface; see AuditEvent.Via.
	Via string

	Limit  int
	Offset int
}

// auditPageSize bounds a page so a wide-open query cannot pull a million rows
// into memory.
const auditPageSize = 100

// AppendAuditEvents writes a batch of audit records.
func (s *Store) AppendAuditEvents(ctx context.Context, events []AuditEvent) error {
	if len(events) == 0 {
		return nil
	}
	if err := s.gdb.WithContext(ctx).CreateInBatches(events, 100).Error; err != nil {
		return fmt.Errorf("append audit events: %w", err)
	}
	return nil
}

// auditQuery applies a filter's predicates. It is shared by the paged read and
// by the export rather than being written twice: an export that answered a
// slightly different question from the table it was taken from would be the
// worst possible kind of evidence — one nobody can reproduce from the screen it
// came off.
func auditQuery(query *gorm.DB, filter AuditFilter) *gorm.DB {
	if filter.UserID != 0 {
		query = query.Where("user_id = ?", filter.UserID)
	}
	if filter.ClusterID != 0 {
		query = query.Where("cluster_id = ?", filter.ClusterID)
	}
	if filter.Verb != "" {
		query = query.Where("verb = ?", filter.Verb)
	}
	if len(filter.Verbs) > 0 {
		query = query.Where("verb IN ?", filter.Verbs)
	}
	if filter.Status != 0 {
		query = query.Where("status = ?", filter.Status)
	}
	if filter.Namespace != "" {
		query = query.Where("namespace = ?", filter.Namespace)
	}
	if filter.Resource != "" {
		query = query.Where("resource = ?", filter.Resource)
	}
	if filter.Name != "" {
		query = query.Where("name = ?", filter.Name)
	}
	if filter.Via != "" {
		query = query.Where("via = ?", filter.Via)
	}
	if filter.SucceededOnly {
		query = query.Where("(error = '' OR error IS NULL) AND status > 0 AND status < ?", 400)
	}
	if filter.Streaming {
		query = query.Where("streaming = ?", true)
	}
	if filter.FailedOnly {
		// A refusal is either an explicit error or a non-2xx answer. A stream's
		// opening record carries 101, which is a success, not a failure.
		query = query.Where("(error <> '' AND error IS NOT NULL) OR status >= ?", 400)
	}
	if filter.Since != nil {
		query = query.Where("at >= ?", *filter.Since)
	}
	if filter.Until != nil {
		query = query.Where("at <= ?", *filter.Until)
	}
	if search := strings.TrimSpace(filter.Search); search != "" {
		like := "%" + strings.ToLower(search) + "%"
		query = query.Where(
			"LOWER(path) LIKE ? OR LOWER(username) LIKE ? OR LOWER(resource) LIKE ? OR LOWER(namespace) LIKE ? OR LOWER(name) LIKE ?",
			like, like, like, like, like,
		)
	}
	return query
}

// ListAuditEvents returns a page of audit records newest first, along with how
// many match the filter in total so the UI can page through them.
func (s *Store) ListAuditEvents(ctx context.Context, filter AuditFilter) ([]AuditEvent, int64, error) {
	query := auditQuery(s.gdb.WithContext(ctx).Model(&AuditEvent{}), filter)

	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count audit events: %w", err)
	}

	limit := filter.Limit
	if limit <= 0 || limit > auditPageSize {
		limit = auditPageSize
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	events := []AuditEvent{}
	err := query.Order("at desc").Order("id desc").
		Limit(limit).Offset(offset).
		Find(&events).Error
	if err != nil {
		return nil, 0, fmt.Errorf("list audit events: %w", err)
	}
	return events, total, nil
}

// AuditExportLimit bounds one export. It is far above the page size and far
// below "the whole table": evidence collection wants the filtered result rather
// than the trail, and a filter that matches half a million rows is a filter
// nobody narrowed. The response says when it hit the bound rather than handing
// over a file that quietly stops.
const AuditExportLimit = 5000

// ExportAuditEvents reads a filtered result for export — the same predicates and
// the same order as the page, without the page. It reports whether the bound was
// reached, because a truncated export presented as complete is the one way this
// feature could do harm.
func (s *Store) ExportAuditEvents(ctx context.Context, filter AuditFilter) ([]AuditEvent, bool, error) {
	query := auditQuery(s.gdb.WithContext(ctx).Model(&AuditEvent{}), filter)

	events := []AuditEvent{}
	// One more than the bound, so "there was more" is a fact rather than an
	// inference from a full page.
	err := query.Order("at desc").Order("id desc").Limit(AuditExportLimit + 1).Find(&events).Error
	if err != nil {
		return nil, false, fmt.Errorf("export audit events: %w", err)
	}
	if len(events) > AuditExportLimit {
		return events[:AuditExportLimit], true, nil
	}
	return events, false, nil
}

// AuditStats is the headline the audit page opens with.
type AuditStats struct {
	Total   int64 `json:"total"`
	Failed  int64 `json:"failed"`
	Streams int64 `json:"streams"`
	// Recorded is whether the trail holds anything at all, inside the window
	// or not. A quiet day on a busy install reads as zeros; only an install
	// that has never recorded a call has nothing to summarize.
	Recorded bool `json:"recorded"`
}

// AuditSummary counts what happened in a window, so the page can lead with the
// shape of the traffic rather than with row one of a long table. The three
// counts are computed in a single pass rather than three round-trips: on a
// table with millions of rows and no matching index, three sequential scans
// are three times slower than one.
func (s *Store) AuditSummary(ctx context.Context, since time.Time) (AuditStats, error) {
	var stats AuditStats
	err := s.gdb.WithContext(ctx).Raw(`
		SELECT
			COUNT(*) AS total,
			COUNT(*) FILTER (WHERE (error <> '' AND error IS NOT NULL) OR status >= 400) AS failed,
			COUNT(*) FILTER (WHERE streaming = true AND phase = 'open') AS streams,
			EXISTS (SELECT 1 FROM audit_events) AS recorded
		FROM audit_events
		WHERE at >= ?`, since).Scan(&stats).Error
	if err != nil {
		return AuditStats{}, fmt.Errorf("audit summary: %w", err)
	}
	return stats, nil
}

// PruneAuditEvents drops records older than the cutoff, so an audit table on a
// busy fleet does not grow without bound. It deletes in batches (see
// pruneBatchSize), and on an error returns how many went before it.
func (s *Store) PruneAuditEvents(ctx context.Context, before time.Time) (int64, error) {
	removed, err := s.pruneByAge(ctx, &AuditEvent{}, "at", "at < ?", before)
	if err != nil {
		return removed, fmt.Errorf("prune audit events: %w", err)
	}
	return removed, nil
}
