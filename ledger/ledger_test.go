package ledger_test

import (
	"errors"
	"math"
	"testing"

	"github.com/jixoai/pay-kit/ledger"
)

func wantCode(t *testing.T, err error, code ledger.ErrorCode) *ledger.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s, got nil", code)
	}
	var le *ledger.Error
	if !errors.As(err, &le) {
		t.Fatalf("expected *ledger.Error, got %T: %v", err, err)
	}
	if le.Code != code {
		t.Fatalf("got %s, want %s (%v)", le.Code, code, err)
	}
	return le
}

func TestJournalBalanced(t *testing.T) {
	entries := []ledger.Entry{
		{Account: "cash", Debit: 1003},
		{Account: "revenue", Credit: 1000},
		{Account: "fee", Credit: 3},
	}
	if err := ledger.ValidateJournal(entries); err != nil {
		t.Fatalf("balanced journal rejected: %v", err)
	}
	journal, err := ledger.NewJournal(entries...)
	if err != nil || len(journal.Entries) != 3 {
		t.Fatalf("NewJournal: %+v, %v", journal, err)
	}
	// Net and balance.
	if entries[0].Net() != 1003 || entries[1].Net() != -1000 {
		t.Fatal("Net incorrect")
	}
	balance, err := ledger.Balance(entries)
	if err != nil || balance != 0 {
		t.Fatalf("Balance = %d, %v", balance, err)
	}
	// Mutating the returned journal must not affect the source slice.
	journal.Entries[0].Debit = 1
	if entries[0].Debit != 1003 {
		t.Fatal("NewJournal aliased the input slice")
	}
}

func TestJournalUnbalancedAndInvalid(t *testing.T) {
	le := wantCode(t, ledger.ValidateJournal([]ledger.Entry{
		{Account: "cash", Debit: 1000},
		{Account: "revenue", Credit: 999},
	}), ledger.CodeUnbalancedJournal)
	if le.Delta != 1 {
		t.Fatalf("Delta = %d, want 1", le.Delta)
	}
	if balance, err := ledger.Balance([]ledger.Entry{{Account: "a", Debit: 10}, {Account: "b", Credit: 4}}); err != nil || balance != 6 {
		t.Fatalf("Balance = %d, %v", balance, err)
	}
	if balance, err := ledger.Balance([]ledger.Entry{{Account: "b", Credit: 4}}); err != nil || balance != -4 {
		t.Fatalf("negative Balance = %d, %v", balance, err)
	}

	// Zero entries / empty journal.
	wantCode(t, ledger.ValidateJournal(nil), ledger.CodeEmptyJournal)
	wantCode(t, ledger.ValidateJournal([]ledger.Entry{{Account: "a"}, {Account: "b"}}), ledger.CodeInvalidEntry)
	wantCode(t, ledger.ValidateJournal([]ledger.Entry{{Account: "", Debit: 1}, {Account: "", Credit: 1}}), ledger.CodeInvalidAccount)
	wantCode(t, ledger.ValidateJournal([]ledger.Entry{{Account: "a", Debit: -1}, {Account: "a", Credit: -1}}), ledger.CodeInvalidAmount)
	wantCode(t, ledger.ValidateJournal([]ledger.Entry{{Account: "a", Debit: 5, Credit: 5}, {Account: "a", Credit: 5}, {Account: "b", Debit: 5}}), ledger.CodeInvalidEntry)
	// Entry-level: both positive is invalid; zero-value alone passes ValidateEntry but not ValidateJournal.
	wantCode(t, ledger.ValidateEntry(ledger.Entry{Account: "a", Debit: 1, Credit: 1}), ledger.CodeInvalidEntry)
	if err := ledger.ValidateEntry(ledger.Entry{Account: "a"}); err != nil {
		t.Fatalf("zero-entry ValidateEntry rejected: %v", err)
	}
	wantCode(t, ledger.ValidateJournal([]ledger.Entry{{Account: "a"}}), ledger.CodeInvalidEntry)
}

func TestOverflowAndZeroValue(t *testing.T) {
	// Overflow on debit sum.
	wantCode(t, ledger.ValidateJournal([]ledger.Entry{
		{Account: "a", Debit: math.MaxInt64},
		{Account: "b", Debit: 1},
		{Account: "c", Credit: math.MaxInt64},
	}), ledger.CodeOverflow)
	// Overflow on credit sum.
	wantCode(t, ledger.ValidateJournal([]ledger.Entry{
		{Account: "a", Credit: math.MaxInt64},
		{Account: "b", Credit: 1},
		{Account: "c", Debit: math.MaxInt64},
	}), ledger.CodeOverflow)
	// Balance overflow.
	if _, err := ledger.Balance([]ledger.Entry{{Account: "a", Debit: math.MaxInt64}, {Account: "b", Debit: 1}}); err == nil {
		t.Fatal("Balance overflow accepted")
	}
	// Extremely large but balanced values work when they do not overflow each side.
	if err := ledger.ValidateJournal([]ledger.Entry{
		{Account: "a", Debit: math.MaxInt64},
		{Account: "b", Credit: math.MaxInt64},
	}); err != nil {
		t.Fatalf("max balanced journal rejected: %v", err)
	}
}

func TestIdempotencyKeys(t *testing.T) {
	valid := []string{"a", "shop-SHOP-1001", "epay:SHOP-1", " 中文 ", "x  y", "中文键", "a" + string(make([]byte, 0))}
	_ = valid
	for _, key := range []string{"a", "shop-SHOP-1001", "epay:SHOP-1", "x  y", "中文键"} {
		got, err := ledger.ValidateIdempotencyKey(key)
		if err != nil || string(got) != key {
			t.Fatalf("ValidateIdempotencyKey(%q) = %q, %v", key, got, err)
		}
	}
	for _, bad := range []string{"", " lead", "trail ", "a\x00b", "a\nb", "a\tb", "a\x7fb", "a\u0085b", "a\u009fb", string([]byte{0xff})} {
		if _, err := ledger.ValidateIdempotencyKey(bad); err == nil {
			t.Fatalf("ValidateIdempotencyKey(%q) accepted", bad)
		} else {
			wantCode(t, err, ledger.CodeInvalidIdempotency)
		}
	}
	long := ""
	for i := 0; i < 257; i++ {
		long += "a"
	}
	if _, err := ledger.ValidateIdempotencyKey(long); err == nil {
		t.Fatal("257-byte key accepted")
	}
	ok256 := long[:256]
	if _, err := ledger.ValidateIdempotencyKey(ok256); err != nil {
		t.Fatalf("256-byte key rejected: %v", err)
	}

	set := ledger.NewIdempotencySet()
	added, err := set.Add("k1")
	if err != nil || !added {
		t.Fatalf("Add k1 = %v, %v", added, err)
	}
	added, err = set.Add("k1")
	if err != nil || added {
		t.Fatalf("duplicate Add = %v, %v", added, err)
	}
	if !set.Seen("k1") || set.Seen("k2") || set.Len() != 1 {
		t.Fatalf("set state wrong: seen=%v len=%d", set.Seen("k1"), set.Len())
	}
	if _, err := set.Add(" bad"); err == nil {
		t.Fatal("invalid key added")
	}
	// Nil-safe helpers.
	var nilSet *ledger.IdempotencySet
	if nilSet.Seen("k1") || nilSet.Len() != 0 {
		t.Fatal("nil set not safe")
	}
	if _, err := nilSet.Add("k1"); err == nil {
		t.Fatal("nil set Add should fail")
	}
}

func TestDedupe(t *testing.T) {
	unique, duplicates, err := ledger.Dedupe([]ledger.IdempotencyKey{"a", "b", "a", "c", "b"})
	if err != nil {
		t.Fatalf("Dedupe: %v", err)
	}
	if len(unique) != 3 || unique[0] != "a" || unique[1] != "b" || unique[2] != "c" {
		t.Fatalf("unique = %v", unique)
	}
	if len(duplicates) != 2 || duplicates[0] != "a" || duplicates[1] != "b" {
		t.Fatalf("duplicates = %v", duplicates)
	}
	if _, _, err := ledger.Dedupe([]ledger.IdempotencyKey{"ok", ""}); err == nil {
		t.Fatal("invalid key accepted")
	}

	kept, dups, err := ledger.DedupeEntries([]ledger.KeyedEntry{
		{Entry: ledger.Entry{Account: "cash", Debit: 10}, Key: "k1"},
		{Entry: ledger.Entry{Account: "rev", Credit: 10}},
		{Entry: ledger.Entry{Account: "cash", Debit: 20}, Key: "k1"},
	})
	if err != nil {
		t.Fatalf("DedupeEntries: %v", err)
	}
	if len(kept) != 2 || len(dups) != 1 || dups[0].Entry.Debit != 20 {
		t.Fatalf("kept=%+v dups=%+v", kept, dups)
	}
	if _, _, err := ledger.DedupeEntries([]ledger.KeyedEntry{{Entry: ledger.Entry{Account: "", Debit: 1}}}); err == nil {
		t.Fatal("invalid entry accepted")
	}
	if _, _, err := ledger.DedupeEntries([]ledger.KeyedEntry{{Entry: ledger.Entry{Account: "a", Debit: 1}, Key: "bad key "}}); err == nil {
		t.Fatal("invalid key accepted")
	}
}

func TestFormatCents(t *testing.T) {
	cases := map[int64]string{
		0:          "0.00",
		1:          "0.01",
		10:         "0.10",
		100:        "1.00",
		1003:       "10.03",
		1234567:    "12345.67",
		9999999998: "99999999.98",
	}
	for cents, want := range cases {
		got, err := ledger.FormatCents(cents)
		if err != nil || got != want {
			t.Fatalf("FormatCents(%d) = %q, %v; want %q", cents, got, err, want)
		}
	}
	if _, err := ledger.FormatCents(-1); err == nil {
		t.Fatal("negative cents accepted")
	} else {
		wantCode(t, err, ledger.CodeInvalidMoney)
	}
	if got := ledger.FormatCentsSigned(-1003); got != "-10.03" {
		t.Fatalf("FormatCentsSigned(-1003) = %q", got)
	}
	if got := ledger.FormatCentsSigned(math.MinInt64); got != "-92233720368547758.08" {
		t.Fatalf("FormatCentsSigned(MinInt64) = %q", got)
	}
	if got := ledger.FormatCentsSigned(math.MaxInt64); got != "92233720368547758.07" {
		t.Fatalf("FormatCentsSigned(MaxInt64) = %q", got)
	}
}
