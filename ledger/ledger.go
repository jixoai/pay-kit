// Package ledger provides integer-cent double-entry bookkeeping primitives:
// balanced journal validation, idempotency key constraints and deduplication
// helpers, and money formatting. It is pure and stateless.
package ledger

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"
)

// ErrorCode identifies a ledger package failure.
type ErrorCode string

// Error codes.
const (
	CodeInvalidAccount     ErrorCode = "INVALID_ACCOUNT"
	CodeInvalidAmount      ErrorCode = "INVALID_AMOUNT"
	CodeUnbalancedJournal  ErrorCode = "UNBALANCED_JOURNAL"
	CodeEmptyJournal       ErrorCode = "EMPTY_JOURNAL"
	CodeInvalidEntry       ErrorCode = "INVALID_ENTRY"
	CodeOverflow           ErrorCode = "OVERFLOW"
	CodeInvalidIdempotency ErrorCode = "INVALID_IDEMPOTENCY_KEY"
	CodeDuplicateEntry     ErrorCode = "DUPLICATE_ENTRY"
	CodeInvalidMoney       ErrorCode = "INVALID_MONEY"
)

// Error is the typed error returned by this package.
type Error struct {
	Code    ErrorCode
	Message string
	// Delta is the unbalanced debit-minus-credit difference when nonzero.
	Delta int64
}

// Error implements error.
func (e *Error) Error() string {
	return fmt.Sprintf("ledger:%s: %s", e.Code, e.Message)
}

// Is supports errors.Is by code.
func (e *Error) Is(target error) bool {
	var other *Error
	if errors.As(target, &other) {
		return e.Code == other.Code
	}
	return false
}

func newError(code ErrorCode, message string) *Error {
	return &Error{Code: code, Message: message}
}

// Entry is one double-entry posting line. Exactly one of Debit or Credit must
// be positive; both zero is a zero-value entry and is only valid when marked
// explicitly (see ValidateEntry). Negative amounts are rejected.
type Entry struct {
	Account string
	Debit   int64
	Credit  int64
}

// ValidateEntry rejects empty accounts, negative amounts, and entries where
// both Debit and Credit are positive. A zero-value (both zero) entry is
// rejected by ValidateJournal because it carries no posting.
func ValidateEntry(entry Entry) error {
	if strings.TrimSpace(entry.Account) == "" {
		return newError(CodeInvalidAccount, "account must not be empty")
	}
	if entry.Debit < 0 || entry.Credit < 0 {
		return newError(CodeInvalidAmount, "debit and credit must not be negative")
	}
	if entry.Debit > 0 && entry.Credit > 0 {
		return newError(CodeInvalidEntry, "an entry must have either a debit or a credit, not both")
	}
	return nil
}

// Net returns debit minus credit for an entry: positive for a debit posting
// and negative for a credit posting.
func (e Entry) Net() int64 {
	return e.Debit - e.Credit
}

// Journal is a sequence of postings that must balance to zero.
type Journal struct {
	Entries []Entry
}

// NewJournal validates entries and computes the balance.
func NewJournal(entries ...Entry) (Journal, error) {
	if err := ValidateJournal(entries); err != nil {
		return Journal{}, err
	}
	return Journal{Entries: append([]Entry(nil), entries...)}, nil
}

// ValidateJournal checks every entry and requires the sum of debits to equal
// the sum of credits with no int64 overflow. An empty journal is rejected.
// Zero-value entries are rejected because they represent no posting.
func ValidateJournal(entries []Entry) error {
	if len(entries) == 0 {
		return newError(CodeEmptyJournal, "journal must contain at least one entry")
	}
	var debits, credits int64
	for _, entry := range entries {
		if err := ValidateEntry(entry); err != nil {
			return err
		}
		if entry.Debit == 0 && entry.Credit == 0 {
			return newError(CodeInvalidEntry, "journal must not contain zero-value entries")
		}
		if entry.Debit > math.MaxInt64-debits {
			return newError(CodeOverflow, "total debit overflows int64")
		}
		debits += entry.Debit
		if entry.Credit > math.MaxInt64-credits {
			return newError(CodeOverflow, "total credit overflows int64")
		}
		credits += entry.Credit
	}
	if debits != credits {
		delta := debits - credits
		return &Error{Code: CodeUnbalancedJournal, Message: "journal debits and credits must balance", Delta: delta}
	}
	return nil
}

// Balance returns the total debit minus total credit for the entries, with
// overflow checking. A balanced journal yields 0.
func Balance(entries []Entry) (int64, error) {
	var debits, credits int64
	for _, entry := range entries {
		if entry.Debit < 0 || entry.Credit < 0 {
			return 0, newError(CodeInvalidAmount, "debit and credit must not be negative")
		}
		if entry.Debit > math.MaxInt64-debits {
			return 0, newError(CodeOverflow, "total debit overflows int64")
		}
		debits += entry.Debit
		if entry.Credit > math.MaxInt64-credits {
			return 0, newError(CodeOverflow, "total credit overflows int64")
		}
		credits += entry.Credit
	}
	if debits < credits {
		return -(credits - debits), nil
	}
	return debits - credits, nil
}

// IdempotencyKey is a validated idempotency key: 1 to 256 UTF-8 bytes, no
// leading or trailing whitespace, and no control characters.
type IdempotencyKey string

// ValidateIdempotencyKey checks the key constraints.
func ValidateIdempotencyKey(key string) (IdempotencyKey, error) {
	if len(key) < 1 || len(key) > 256 {
		return "", newError(CodeInvalidIdempotency, "idempotency key must be 1 to 256 UTF-8 bytes")
	}
	if !utf8.ValidString(key) {
		return "", newError(CodeInvalidIdempotency, "idempotency key must be valid UTF-8")
	}
	if key != strings.TrimSpace(key) {
		return "", newError(CodeInvalidIdempotency, "idempotency key must not have leading or trailing whitespace")
	}
	for _, r := range key {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return "", newError(CodeInvalidIdempotency, "idempotency key must not contain control characters")
		}
	}
	return IdempotencyKey(key), nil
}

// IdempotencySet tracks seen idempotency keys in memory. It is a helper, not a
// persistence layer; callers remain responsible for durable uniqueness and
// concurrency.
type IdempotencySet struct {
	seen map[IdempotencyKey]struct{}
}

// NewIdempotencySet returns an empty set.
func NewIdempotencySet() *IdempotencySet {
	return &IdempotencySet{seen: make(map[IdempotencyKey]struct{})}
}

// Seen reports whether key has already been recorded.
func (s *IdempotencySet) Seen(key IdempotencyKey) bool {
	if s == nil {
		return false
	}
	_, ok := s.seen[key]
	return ok
}

// Add records key and returns true when it was newly added. If key was already
// present, Add returns false and leaves the set unchanged. Invalid keys are
// rejected with CodeInvalidIdempotency.
func (s *IdempotencySet) Add(key IdempotencyKey) (bool, error) {
	if _, err := ValidateIdempotencyKey(string(key)); err != nil {
		return false, err
	}
	if s == nil {
		return false, newError(CodeInvalidIdempotency, "idempotency set is nil")
	}
	if s.seen == nil {
		s.seen = make(map[IdempotencyKey]struct{})
	}
	if _, exists := s.seen[key]; exists {
		return false, nil
	}
	s.seen[key] = struct{}{}
	return true, nil
}

// Len returns the number of recorded keys.
func (s *IdempotencySet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.seen)
}

// Dedupe filters entries by idempotency key, keeping the first occurrence and
// reporting the duplicates. Duplicate keys are returned in input order.
func Dedupe(keys []IdempotencyKey) (unique []IdempotencyKey, duplicates []IdempotencyKey, err error) {
	seen := make(map[IdempotencyKey]struct{}, len(keys))
	for _, key := range keys {
		if _, err := ValidateIdempotencyKey(string(key)); err != nil {
			return nil, nil, err
		}
		if _, exists := seen[key]; exists {
			duplicates = append(duplicates, key)
			continue
		}
		seen[key] = struct{}{}
		unique = append(unique, key)
	}
	return unique, duplicates, nil
}

// EntriesWithKeys pairs entries with optional idempotency keys for
// deduplication workflows.
type KeyedEntry struct {
	Entry Entry
	Key   IdempotencyKey
}

// DedupeEntries validates entries and filters duplicates by key, keeping the
// first occurrence. Entries without keys are all kept. Every key is validated.
func DedupeEntries(items []KeyedEntry) ([]Entry, []KeyedEntry, error) {
	seen := make(map[IdempotencyKey]struct{}, len(items))
	kept := make([]Entry, 0, len(items))
	duplicates := make([]KeyedEntry, 0)
	for _, item := range items {
		if err := ValidateEntry(item.Entry); err != nil {
			return nil, nil, err
		}
		if item.Key == "" {
			kept = append(kept, item.Entry)
			continue
		}
		if _, err := ValidateIdempotencyKey(string(item.Key)); err != nil {
			return nil, nil, err
		}
		if _, exists := seen[item.Key]; exists {
			duplicates = append(duplicates, item)
			continue
		}
		seen[item.Key] = struct{}{}
		kept = append(kept, item.Entry)
	}
	return kept, duplicates, nil
}

// FormatCents formats non-negative cents as a two-decimal yuan string.
func FormatCents(cents int64) (string, error) {
	if cents < 0 {
		return "", newError(CodeInvalidMoney, "amount must be non-negative integer cents")
	}
	return FormatCentsSigned(cents), nil
}

// FormatCentsSigned formats signed cents with a leading "-" for negative
// values, for example -1003 -> "-10.03".
func FormatCentsSigned(cents int64) string {
	if cents == math.MinInt64 {
		// Handle the most negative value without overflow.
		return "-" + formatUnsigned(uint64(math.MaxInt64)+1)
	}
	if cents < 0 {
		return "-" + formatUnsigned(uint64(-cents))
	}
	return formatUnsigned(uint64(cents))
}

func formatUnsigned(cents uint64) string {
	whole := cents / 100
	fraction := cents % 100
	var buf [32]byte
	i := len(buf)
	buf[i-1] = byte('0' + fraction%10)
	buf[i-2] = byte('0' + fraction/10)
	buf[i-3] = '.'
	i -= 3
	if whole == 0 {
		i--
		buf[i] = '0'
	} else {
		for whole > 0 {
			i--
			buf[i] = byte('0' + whole%10)
			whole /= 10
		}
	}
	return string(buf[i:])
}
