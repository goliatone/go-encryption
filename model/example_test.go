package model_test

import (
	"context"
	"database/sql"

	enc "github.com/goliatone/go-encryption"
	"github.com/goliatone/go-encryption/model"
)

// ExampleEncode shows the field boundary inside an authorized SQL store.
// The transaction owner checks the affected count, verifies the final row
// and commits or rolls back. The trusted site and sequence are immutable.
func ExampleEncode() {
	write := func(ctx context.Context, tx *sql.Tx, c enc.FieldCodec, site string, seq uint64, group string, mrn *string) (sql.Result, error) {
		f := model.Field{Model: "patient.v1", ID: "mrn.v1", Policy: "identity", Normalizer: enc.Exact, Max: enc.MaxField}
		id := enc.Composite(enc.TextPart(site), enc.UintPart(seq))
		pair, err := model.Encode(ctx, c, f, site, id, mrn)
		if err != nil {
			return nil, err
		}
		return tx.ExecContext(ctx, "UPDATE patients SET mrn = ?, mrn_idx = ? WHERE site = ? AND seq = ? AND owner_group = ?", pair.Value, pair.Index, site, seq, group)
	}
	_ = write
}
