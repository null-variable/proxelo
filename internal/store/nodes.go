package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"
)

func migrateNodeTokens(ctx context.Context, tx *sql.Tx) error {
	return execAll(ctx, tx,
		`CREATE TABLE node_tokens (
			id         TEXT NOT NULL PRIMARY KEY,
			name       TEXT NOT NULL UNIQUE,
			hash       BLOB NOT NULL,
			created_at TEXT NOT NULL,
			last_used  TEXT NOT NULL DEFAULT ''
		)`,
	)
}

// NodeToken lets a proxy on another host connect over the node port. Its
// name is the node ID the proxy is known by. Only the secret's hash is
// stored.
type NodeToken struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
	LastUsed  time.Time `json:"lastUsed,omitzero"`

	Hash []byte `json:"-"`
}

func (s *Store) CreateNodeToken(ctx context.Context, t *NodeToken) error {
	t.CreatedAt = s.now()
	_, err := s.db.ExecContext(ctx, `INSERT INTO node_tokens (id, name, hash, created_at) VALUES (?, ?, ?, ?)`,
		t.ID, t.Name, t.Hash, formatTime(t.CreatedAt))
	if errorsContains(err, "UNIQUE constraint failed: node_tokens.name") {
		return ErrNameTaken
	}
	return err
}

const nodeTokenCols = `id, name, hash, created_at, last_used`

func scanNodeToken(row interface{ Scan(...any) error }) (*NodeToken, error) {
	t := &NodeToken{}
	var created, used string
	if err := row.Scan(&t.ID, &t.Name, &t.Hash, &created, &used); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var err error
	if t.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	if t.LastUsed, err = parseTime(used); err != nil {
		return nil, err
	}
	return t, nil
}

// NodeToken returns a node token by ID.
func (s *Store) NodeToken(ctx context.Context, id string) (*NodeToken, error) {
	return scanNodeToken(s.db.QueryRowContext(ctx, `SELECT `+nodeTokenCols+` FROM node_tokens WHERE id = ?`, id))
}

// NodeTokens lists the node tokens by name.
func (s *Store) NodeTokens(ctx context.Context) ([]*NodeToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+nodeTokenCols+` FROM node_tokens ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NodeToken{}
	for rows.Next() {
		t, err := scanNodeToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// NodeTokenUsed records when a node last connected with t.
func (s *Store) NodeTokenUsed(ctx context.Context, t *NodeToken) error {
	_, err := s.db.ExecContext(ctx, `UPDATE node_tokens SET last_used = ? WHERE id = ?`, formatTime(s.now()), t.ID)
	return err
}

// DeleteNodeToken removes node token id and returns it.
func (s *Store) DeleteNodeToken(ctx context.Context, id string) (*NodeToken, error) {
	t, err := s.NodeToken(ctx, id)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM node_tokens WHERE id = ?`, id); err != nil {
		return nil, err
	}
	return t, nil
}

// seenNodesKey keeps the IDs of the proxies that ever connected.
const seenNodesKey = "nodes.seen"

// seenMu serializes the read-modify-write of seenNodesKey.
var seenMu sync.Mutex

// NodeSeen records that proxy id connected.
func (s *Store) NodeSeen(ctx context.Context, id string) error {
	seenMu.Lock()
	defer seenMu.Unlock()
	ids, err := s.seenNodes(ctx)
	if err != nil || slices.Contains(ids, id) {
		return err
	}
	b, err := json.Marshal(append(ids, id))
	if err != nil {
		return err
	}
	return s.Put(ctx, seenNodesKey, b)
}

func (s *Store) seenNodes(ctx context.Context) ([]string, error) {
	b, err := s.Value(ctx, seenNodesKey)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	return ids, json.Unmarshal(b, &ids)
}

// KnownNodes are the node IDs of proxies that ever connected and the names
// of node tokens, sorted.
func (s *Store) KnownNodes(ctx context.Context) ([]string, error) {
	ids, err := s.seenNodes(ctx)
	if err != nil {
		return nil, err
	}
	ts, err := s.NodeTokens(ctx)
	if err != nil {
		return nil, err
	}
	for _, t := range ts {
		ids = append(ids, t.Name)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// ForgetNode drops a node ID recorded by NodeSeen.
func (s *Store) ForgetNode(ctx context.Context, id string) error {
	seenMu.Lock()
	defer seenMu.Unlock()
	ids, err := s.seenNodes(ctx)
	if err != nil {
		return err
	}
	b, err := json.Marshal(slices.DeleteFunc(ids, func(x string) bool { return x == id }))
	if err != nil {
		return err
	}
	return s.Put(ctx, seenNodesKey, b)
}
