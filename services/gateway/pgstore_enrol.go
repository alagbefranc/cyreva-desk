package gateway

import (
	"context"
)

// PoolSize is the most connections the store opens to the database.
func (s *PGStore) PoolSize() int { return int(s.pool.Config().MaxConns) }

// EnrolClinics answers many EnrolClinic questions in one statement: one
// round trip and one pooled connection, however many tokens. It only reads
// and takes no lock; "" stands for a token EnrolClinic would refuse.
func (s *PGStore) EnrolClinics(ctx context.Context, lookups []EnrolLookup) ([]string, error) {
	hashes := make([][]byte, len(lookups))
	keys := make([][]byte, len(lookups))
	for i, l := range lookups {
		hashes[i] = hashToken(l.Token)
		keys[i] = []byte(l.Key)
	}
	out := make([]string, len(lookups))
	rows, err := s.pool.Query(ctx,
		`select q.i, gateway_enrol_clinic(q.h, q.k)::text
		   from unnest($1::bytea[], $2::bytea[]) with ordinality as q(h, k, i)`, hashes, keys)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var i int
			var clinic *string
			if err = rows.Scan(&i, &clinic); err != nil {
				break
			}
			if i >= 1 && i <= len(out) && clinic != nil {
				out[i-1] = *clinic
			}
		}
		if err == nil {
			err = rows.Err()
		}
	}
	if err != nil {
		// A read: giving it up at the deadline leaves nothing behind.
		if ctx.Err() != nil {
			return nil, ErrBusy
		}
		return nil, mapCheckinError(err)
	}
	return out, nil
}
