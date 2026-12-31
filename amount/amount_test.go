package amount_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jixoai/pay-kit/amount"
)

func wantCode(t *testing.T, err error, code amount.ErrorCode) *amount.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s, got nil", code)
	}
	var ae *amount.Error
	if !errors.As(err, &ae) {
		t.Fatalf("expected *amount.Error, got %T: %v", err, err)
	}
	if ae.Code != code {
		t.Fatalf("got code %s, want %s (%v)", ae.Code, code, err)
	}
	return ae
}

func TestValidateCentsAndSlot(t *testing.T) {
	for _, valid := range []int64{1, 2, 1000, 9_999_999_998} {
		if err := amount.ValidateCents(valid); err != nil {
			t.Fatalf("ValidateCents(%d): %v", valid, err)
		}
	}
	for _, invalid := range []int64{-1, 0, 9_999_999_999} {
		wantCode(t, amount.ValidateCents(invalid), amount.CodeInvalidCents)
	}
	for _, valid := range []amount.Slot{-10, -1, 0, 1, 10} {
		if err := valid.Validate(); err != nil {
			t.Fatalf("Slot(%d).Validate: %v", valid, err)
		}
		if !valid.Valid() {
			t.Fatalf("Slot(%d).Valid() = false", valid)
		}
	}
	for _, invalid := range []amount.Slot{-11, 11, 99, -1000} {
		wantCode(t, invalid.Validate(), amount.CodeInvalidSlot)
		if invalid.Valid() {
			t.Fatalf("Slot(%d).Valid() = true", invalid)
		}
	}
}

func TestAssignCandidateSignedOrder(t *testing.T) {
	now := time.Unix(1800000000, 0)
	// Empty set: negative first (lucky red packet -0.01).
	alloc, err := amount.AssignCandidate(amount.AssignInput{BaseCents: 1000, Occupied: amount.OccupiedSet{}, Now: now})
	if err != nil || alloc.Slot != -1 || alloc.PayableCents != 999 {
		t.Fatalf("unexpected alloc: %+v, %v", alloc, err)
	}
	// Occupied -1 skips to -2.
	occupied := amount.OccupiedSet{-1: {InUse: true}}
	alloc, err = amount.AssignCandidate(amount.AssignInput{BaseCents: 1000, Occupied: occupied, Now: now})
	if err != nil || alloc.Slot != -2 || alloc.PayableCents != 998 {
		t.Fatalf("unexpected alloc: %+v, %v", alloc, err)
	}
	// Cooling-down -1 is skipped and retry-after records its end.
	coolingUntil := now.Add(10 * time.Minute)
	alloc, err = amount.AssignCandidate(amount.AssignInput{BaseCents: 1000, Occupied: amount.OccupiedSet{
		-1: {CooldownUntil: coolingUntil},
	}, Now: now})
	if err != nil || alloc.Slot != -2 {
		t.Fatalf("expected slot -2, got %+v, %v", alloc, err)
	}
	// MaxOffset limits the range to -3..+3; exhausted reports earliest retry-after.
	allOccupied := amount.OccupiedSet{}
	for slot := amount.Slot(-3); slot <= 3; slot++ {
		allOccupied[slot] = amount.SlotState{InUse: true}
	}
	_, err = amount.AssignCandidate(amount.AssignInput{BaseCents: 1000, MaxOffset: 3, Occupied: allOccupied, Now: now})
	ae := wantCode(t, err, amount.CodeNoSlot)
	if !errors.Is(err, amount.ErrNoSlot) {
		t.Fatal("errors.Is(err, ErrNoSlot) failed")
	}
	if !ae.RetryAfter.IsZero() {
		t.Fatalf("in-use-only exhaustion should have zero retry-after, got %v", ae.RetryAfter)
	}
	// Cooling-only exhaustion reports earliest cooldown across the whole -3..+3 range.
	cooling := amount.OccupiedSet{}
	for slot := amount.Slot(-3); slot <= 3; slot++ {
		cooling[slot] = amount.SlotState{CooldownUntil: now.Add(30 * time.Minute)}
	}
	// slot 0 is not scanned when AllowZeroOffset is false; -1 is the earliest.
	cooling[amount.Slot(-1)] = amount.SlotState{CooldownUntil: now.Add(10 * time.Minute)}
	_, err = amount.AssignCandidate(amount.AssignInput{BaseCents: 1000, MaxOffset: 3, Occupied: cooling, Now: now})
	ae = wantCode(t, err, amount.CodeNoSlot)
	if !ae.RetryAfter.Equal(now.Add(10 * time.Minute)) {
		t.Fatalf("RetryAfter = %v, want earliest cooldown", ae.RetryAfter)
	}
	// A cooldown that already expired is reusable.
	alloc, err = amount.AssignCandidate(amount.AssignInput{BaseCents: 1000, Occupied: amount.OccupiedSet{
		-1: {CooldownUntil: now.Add(-time.Second)},
	}, Now: now})
	if err != nil || alloc.Slot != -1 {
		t.Fatalf("expired cooldown should be reusable: %+v, %v", alloc, err)
	}
	// AllowZeroOffset yields the base amount with slot 0 (after negatives).
	negOccupied := amount.OccupiedSet{}
	for slot := amount.Slot(-10); slot <= -1; slot++ {
		negOccupied[slot] = amount.SlotState{InUse: true}
	}
	alloc, err = amount.AssignCandidate(amount.AssignInput{BaseCents: 1000, AllowZeroOffset: true, Occupied: negOccupied, Now: now})
	if err != nil || alloc.Slot != 0 || alloc.PayableCents != 1000 {
		t.Fatalf("zero offset alloc: %+v, %v", alloc, err)
	}
	// Without AllowZeroOffset, 0 is skipped and positives start at +1.
	alloc, err = amount.AssignCandidate(amount.AssignInput{BaseCents: 1000, Occupied: negOccupied, Now: now})
	if err != nil || alloc.Slot != 1 || alloc.PayableCents != 1001 {
		t.Fatalf("positive offset alloc: %+v, %v", alloc, err)
	}
	// Base near maximum caps the effective positive range without overflow.
	alloc, err = amount.AssignCandidate(amount.AssignInput{BaseCents: amount.MaxCents, Occupied: amount.OccupiedSet{}, Now: now})
	if err != nil || alloc.Slot != -1 || alloc.PayableCents != amount.MaxCents-1 {
		t.Fatalf("max base alloc: %+v, %v", alloc, err)
	}
	// Base 1: negative slots would drop below 1, so the smallest valid is +1.
	alloc, err = amount.AssignCandidate(amount.AssignInput{BaseCents: 1, Occupied: amount.OccupiedSet{}, Now: now})
	if err != nil || alloc.Slot != 1 || alloc.PayableCents != 2 {
		t.Fatalf("min base alloc: %+v, %v", alloc, err)
	}
	// Base 3: integers -1, -2 valid; -3 drops to 0 and is skipped.
	alloc, err = amount.AssignCandidate(amount.AssignInput{BaseCents: 3, Occupied: amount.OccupiedSet{}, Now: now})
	if err != nil || alloc.Slot != -1 || alloc.PayableCents != 2 {
		t.Fatalf("base 3 alloc: %+v, %v", alloc, err)
	}
	if _, err := amount.AssignCandidate(amount.AssignInput{BaseCents: 3, MaxOffset: 10, Occupied: amount.OccupiedSet{-1: {InUse: true}, -2: {InUse: true}}, Now: now}); err != nil {
		// -10..-3 are invalid (payable <=0), 0 skipped, +1 is valid.
		t.Fatalf("base 3 fallback to positive: %v", err)
	}
	// Invalid inputs.
	wantCode(t, func() error { _, e := amount.AssignCandidate(amount.AssignInput{BaseCents: 0, Now: now}); return e }(), amount.CodeInvalidCents)
	wantCode(t, func() error {
		_, e := amount.AssignCandidate(amount.AssignInput{BaseCents: 1000, MaxOffset: 100, Now: now})
		return e
	}(), amount.CodeInvalidOffset)
	wantCode(t, func() error {
		_, e := amount.AssignCandidate(amount.AssignInput{BaseCents: 1000, MaxOffset: -11, Now: now})
		return e
	}(), amount.CodeInvalidOffset)
}

func TestAssignCandidateSlotZeroOccupancy(t *testing.T) {
	now := time.Unix(1800000000, 0)
	// Slot 0 without occupancy is available when AllowZeroOffset is set and
	// the range is restricted to zero-offset only.
	alloc, err := amount.AssignCandidate(amount.AssignInput{
		BaseCents: 1000, AllowZeroOffset: true, MaxOffset: amount.MaxOffsetZeroOnly, Occupied: amount.OccupiedSet{}, Now: now,
	})
	if err != nil || alloc.Slot != 0 || alloc.PayableCents != 1000 {
		t.Fatalf("empty slot 0 alloc: %+v, %v", alloc, err)
	}
	// An in-use slot 0 is not assignable even when it is the only candidate.
	_, err = amount.AssignCandidate(amount.AssignInput{
		BaseCents: 1000, AllowZeroOffset: true, MaxOffset: amount.MaxOffsetZeroOnly, Occupied: amount.OccupiedSet{0: {InUse: true}}, Now: now,
	})
	ae := wantCode(t, err, amount.CodeNoSlot)
	if !ae.RetryAfter.IsZero() {
		t.Fatalf("in-use slot 0 should not set RetryAfter: %v", ae.RetryAfter)
	}
	// A cooling-down slot 0 is skipped and reported via RetryAfter.
	until := now.Add(15 * time.Minute)
	_, err = amount.AssignCandidate(amount.AssignInput{
		BaseCents: 1000, AllowZeroOffset: true, MaxOffset: amount.MaxOffsetZeroOnly, Occupied: amount.OccupiedSet{0: {CooldownUntil: until}}, Now: now,
	})
	ae = wantCode(t, err, amount.CodeNoSlot)
	if !ae.RetryAfter.Equal(until) {
		t.Fatalf("slot 0 RetryAfter = %v, want %v", ae.RetryAfter, until)
	}
	// With a wider range and negative slots occupied, an occupied slot 0 falls through to +1.
	weird := amount.OccupiedSet{0: {InUse: true}}
	for slot := amount.Slot(-10); slot <= -1; slot++ {
		weird[slot] = amount.SlotState{InUse: true}
	}
	alloc, err = amount.AssignCandidate(amount.AssignInput{
		BaseCents: 1000, AllowZeroOffset: true, MaxOffset: 1, Occupied: weird, Now: now,
	})
	if err != nil || alloc.Slot != 1 || alloc.PayableCents != 1001 {
		t.Fatalf("slot 0 occupied fallback: %+v, %v", alloc, err)
	}
	// Expired slot 0 cooldown is reusable.
	alloc, err = amount.AssignCandidate(amount.AssignInput{
		BaseCents: 1000, AllowZeroOffset: true, MaxOffset: amount.MaxOffsetZeroOnly,
		Occupied: amount.OccupiedSet{0: {CooldownUntil: now.Add(-time.Second)}}, Now: now,
	})
	if err != nil || alloc.Slot != 0 || alloc.PayableCents != 1000 {
		t.Fatalf("expired slot 0 cooldown: %+v, %v", alloc, err)
	}
	// MaxOffsetZeroOnly without AllowZeroOffset is an invalid configuration.
	_, err = amount.AssignCandidate(amount.AssignInput{
		BaseCents: 1000, MaxOffset: amount.MaxOffsetZeroOnly, Now: now,
	})
	wantCode(t, err, amount.CodeInvalidOffset)
}

func TestSlotExhaustedAllSignedSlots(t *testing.T) {
	now := time.Unix(1800000000, 0)
	occupied := amount.OccupiedSet{}
	for slot := amount.Slot(-10); slot <= 10; slot++ {
		occupied[slot] = amount.SlotState{InUse: true}
	}
	_, err := amount.NextSlot(occupied, now)
	ae := wantCode(t, err, amount.CodeNoSlot)
	if !errors.Is(err, amount.ErrNoSlot) {
		t.Fatal("errors.Is ErrNoSlot failed")
	}
	if !ae.RetryAfter.IsZero() {
		t.Fatal("in-use exhaustion should not set RetryAfter")
	}
	// NextSlot uses BaseCents=1, so negative slots are impossible; +1..+10.
	if _, err := amount.NextSlot(nil, now); err != nil {
		t.Fatalf("empty set: %v", err)
	}
	slot, err := amount.NextSlot(amount.OccupiedSet{1: {}, 2: {InUse: true}}, now)
	if err != nil || slot != 1 {
		t.Fatalf("expired cooldown slot: %v, %v", slot, err)
	}
	// Positive-slot exhaustion at base 1 needs +1..+10 all occupied.
	pos := amount.OccupiedSet{}
	for s := amount.Slot(1); s <= 10; s++ {
		pos[s] = amount.SlotState{InUse: true}
	}
	if _, err := amount.NextSlot(pos, now); !errors.Is(err, amount.ErrNoSlot) {
		t.Fatalf("positive exhaustion: %v", err)
	}
}

func TestCooldownUntil(t *testing.T) {
	now := time.Unix(1800000000, 0)
	until, err := amount.CooldownUntil(now, 10*time.Minute)
	if err != nil || !until.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("CooldownUntil = %v, %v", until, err)
	}
	if _, err := amount.CooldownUntil(time.Time{}, time.Minute); err == nil {
		t.Fatal("zero end time accepted")
	}
	if _, err := amount.CooldownUntil(now, -time.Second); err == nil {
		t.Fatal("negative cooldown accepted")
	}
	if _, err := amount.CooldownUntil(now, 2*time.Hour); err == nil {
		t.Fatal("oversized cooldown accepted")
	}
	if err := amount.ValidateCooldown(amount.DefaultCooldown); err != nil {
		t.Fatal(err)
	}
	if err := amount.ValidateCooldown(30 * time.Second); err == nil {
		t.Fatal("below-min cooldown accepted")
	}
	if err := amount.ValidateCooldown(2 * time.Hour); err == nil {
		t.Fatal("above-max cooldown accepted")
	}
	state, err := amount.ReleaseState(now, time.Minute)
	if err != nil || state.InUse || !state.CooldownUntil.Equal(now.Add(time.Minute)) {
		t.Fatalf("ReleaseState = %+v, %v", state, err)
	}
}

type fixedRand struct {
	value int64
	err   error
	calls int
}

func (r *fixedRand) Int63n(n int64) (int64, error) {
	r.calls++
	if r.err != nil {
		return 0, r.err
	}
	if r.value >= n {
		return r.value % n, nil
	}
	return r.value, nil
}

func TestSelectChannelModes(t *testing.T) {
	channels := []amount.ChannelWeight{{Code: "a", Weight: 0}, {Code: "b", Weight: 3}, {Code: "c", Weight: 1}, {Code: "d", Weight: 0}}

	// fixed picks the first eligible channel without rng.
	rng := &fixedRand{value: 2}
	got, err := amount.SelectChannel(amount.ModeFixed, channels, rng)
	if err != nil || got.Code != "b" || rng.calls != 0 {
		t.Fatalf("fixed = %+v, %v calls=%d", got, err, rng.calls)
	}
	// weighted: total 4; draws map to b for 0..2 and c for 3.
	for draw, want := range map[int64]string{0: "b", 1: "b", 2: "b", 3: "c"} {
		r := &fixedRand{value: draw}
		got, err := amount.SelectChannel(amount.ModeWeighted, channels, r)
		if err != nil || got.Code != want || r.calls != 1 {
			t.Fatalf("weighted draw %d = %+v, %v", draw, got, err)
		}
	}
	// random: uniform over two eligible channels b and c.
	for draw, want := range map[int64]string{0: "b", 1: "c"} {
		r := &fixedRand{value: draw}
		got, err := amount.SelectChannel(amount.ModeRandom, channels, r)
		if err != nil || got.Code != want || r.calls != 1 {
			t.Fatalf("random draw %d = %+v, %v", draw, got, err)
		}
	}
	// Single channel returns without consulting rng in every mode.
	single := []amount.ChannelWeight{{Code: "only", Weight: 0}, {Code: "solo", Weight: 7}}
	for _, mode := range []amount.Mode{amount.ModeFixed, amount.ModeRandom, amount.ModeWeighted} {
		r := &fixedRand{value: 0}
		got, err := amount.SelectChannel(mode, single, r)
		if err != nil || got.Code != "solo" || r.calls != 0 {
			t.Fatalf("single %s = %+v, %v calls=%d", mode, got, err, r.calls)
		}
	}
	// No channels or all zero weights.
	if _, err := amount.SelectChannel(amount.ModeFixed, nil, nil); !errors.Is(err, amount.ErrNoChannel) {
		t.Fatalf("nil channels: %v", err)
	}
	if _, err := amount.SelectChannel(amount.ModeWeighted, []amount.ChannelWeight{{Code: "a", Weight: 0}}, nil); !errors.Is(err, amount.ErrNoChannel) {
		t.Fatalf("all zero weights: %v", err)
	}
	// Invalid inputs.
	wantCode(t, func() error {
		_, e := amount.SelectChannel("shuffle", channels, nil)
		return e
	}(), amount.CodeInvalidMode)
	wantCode(t, func() error {
		_, e := amount.SelectChannel(amount.ModeFixed, []amount.ChannelWeight{{Code: "a", Weight: -1}}, nil)
		return e
	}(), amount.CodeInvalidWeight)
	wantCode(t, func() error {
		_, e := amount.SelectChannel(amount.ModeFixed, []amount.ChannelWeight{{Code: "", Weight: 1}}, nil)
		return e
	}(), amount.CodeInvalidChannel)
	wantCode(t, func() error {
		_, e := amount.SelectChannel(amount.ModeFixed, []amount.ChannelWeight{{Code: "a", Weight: 1}, {Code: "a", Weight: 2}}, nil)
		return e
	}(), amount.CodeInvalidChannel)
	wantCode(t, func() error {
		_, e := amount.SelectChannel(amount.ModeWeighted, []amount.ChannelWeight{{Code: "a", Weight: 1}, {Code: "b", Weight: 1}}, &fixedRand{err: errors.New("boom")})
		return e
	}(), amount.CodeRandomSource)
	// int64 overflow in total weight.
	wantCode(t, func() error {
		_, e := amount.SelectChannel(amount.ModeWeighted, []amount.ChannelWeight{{Code: "a", Weight: 1 << 62}, {Code: "b", Weight: 1 << 62}, {Code: "c", Weight: 1 << 62}}, &fixedRand{})
		return e
	}(), amount.CodeInvalidWeight)
}

func TestChannelOrder(t *testing.T) {
	// ChannelOrder preserves input order and drops zero-weight channels.
	codes, err := amount.ChannelOrder([]amount.ChannelWeight{{Code: "b", Weight: 1}, {Code: "a", Weight: 2}, {Code: "z", Weight: 0}})
	if err != nil || len(codes) != 2 || codes[0] != "b" || codes[1] != "a" {
		t.Fatalf("ChannelOrder = %v, %v", codes, err)
	}
	if _, err := amount.ChannelOrder([]amount.ChannelWeight{{Code: "", Weight: 1}}); err == nil {
		t.Fatal("empty code accepted")
	}
}
