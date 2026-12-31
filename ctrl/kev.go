package ctrl

import (
	"context"
	"errors"
	"slices"

	"github.com/zema1/watchvuln/ent"
	"github.com/zema1/watchvuln/ent/vulninformation"
	"github.com/zema1/watchvuln/grab"
)

// A KEV snapshot is also its own checkpoint. Commit every change together
// before returning new keys to the notifier. Retain withdrawn entries so a
// reappearance is not treated as a new listing.
func (w *WatchVulnApp) syncKEV(ctx context.Context, items []*grab.VulnInfo) ([]*grab.VulnInfo, error) {
	if len(items) == 0 {
		return nil, errors.New("empty KEV snapshot")
	}
	tx, err := w.db.Tx(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.VulnInformation.Query().Where(vulninformation.KeyHasSuffix("_KEV")).All(ctx)
	if err != nil {
		return nil, err
	}
	known := make(map[string]*ent.VulnInformation, len(rows))
	for _, row := range rows {
		known[row.Key] = row
	}
	var additions []*grab.VulnInfo
	for _, v := range items {
		old := known[v.UniqueKey]
		if old == nil {
			additions = append(additions, v)
			continue
		}
		// Editorial corrections are not new KEV events. Never reset pushed
		// or overwrite links collected independently by the notification path.
		if len(v.References) == 0 {
			v.References = old.References
		}
		if old.Title == v.Title && old.Description == v.Description && old.Cve == v.CVE &&
			old.Severity == string(v.Severity) && old.Disclosure == v.Disclosure && old.From == v.From &&
			old.Solutions == v.Solutions && slices.Equal(old.References, v.References) && slices.Equal(old.Tags, v.Tags) {
			continue
		}
		if err := old.Update().SetTitle(v.Title).SetDescription(v.Description).SetSeverity(string(v.Severity)).
			SetCve(v.CVE).SetDisclosure(v.Disclosure).SetSolutions(v.Solutions).
			SetReferences(v.References).SetTags(v.Tags).SetFrom(v.From).Exec(ctx); err != nil {
			return nil, err
		}
	}
	// Also fit databases with the legacy SQLite limit of 999 bind parameters.
	for chunk := range slices.Chunk(additions, 50) {
		creates := make([]*ent.VulnInformationCreate, 0, len(chunk))
		for _, v := range chunk {
			creates = append(creates, tx.VulnInformation.Create().SetKey(v.UniqueKey).
				SetTitle(v.Title).SetDescription(v.Description).SetSeverity(string(v.Severity)).
				SetCve(v.CVE).SetDisclosure(v.Disclosure).SetSolutions(v.Solutions).
				SetReferences(v.References).SetTags(v.Tags).SetFrom(v.From).SetPushed(false))
		}
		if err := tx.VulnInformation.CreateBulk(creates...).Exec(ctx); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	for _, v := range additions {
		v.Reason = []string{grab.ReasonNewCreated}
	}
	return additions, nil
}
