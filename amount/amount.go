// Package amount provides pure functions for integer-cent amount validation,
// signed tail-slot allocation (-0.10..+0.10 yuan relative to the original
// price, negative offsets first as a lucky-red-packet discount), cooldown
// bookkeeping, and channel selection.
//
// Nothing in this package shares state or performs I/O. Callers pass the
// occupied slots, cooldown information, current time, and (for random modes)
// a random source explicitly, which keeps every function deterministic and
// easy to test. Concurrency control belongs to the caller.
package amount

import (
	"errors"
	"fmt"
	"time"
)

// Bounds and defaults.
const (
	// MinCents is the smallest valid positive amount in cents.
	MinCents int64 = 1
	// MaxCents is the largest valid original amount in cents (9,999,999,998).
	MaxCents int64 = 9_999_999_998
	// MaxPayableCents is the largest payable amount: MaxCents + 1.
	MaxPayableCents int64 = MaxCents + 1

	// MinTailSlot is the largest negative tail offset in cents (-0.10 yuan).
	MinTailSlot Slot = -10
	// MaxTailSlot is the largest positive tail offset in cents (+0.10 yuan).
	MaxTailSlot Slot = 10
	// TailSlotCount is the number of signed tail slots (-10..+10 = 21).
	TailSlotCount = 21
	// MaxOffsetZeroOnly selects a zero-offset-only range (payable == base):
	// AssignInput.MaxOffset = MaxOffsetZeroOnly together with
	// AllowZeroOffset=true considers slot 0 exclusively. It is outside the
	// signed slot range (-10..+10).
	MaxOffsetZeroOnly Slot = -1000

	// DefaultCooldown is the default reuse cooldown.
	DefaultCooldown = 600 * time.Second
	// MinCooldown is the smallest configured reuse cooldown.
	MinCooldown = 60 * time.Second
	// MaxCooldown is the largest configured reuse cooldown.
	MaxCooldown = 3600 * time.Second
)

// ErrorCode identifies an amount package failure.
type ErrorCode string

// Error codes.
const (
	CodeInvalidCents    ErrorCode = "INVALID_CENTS"
	CodeInvalidSlot     ErrorCode = "INVALID_SLOT"
	CodeInvalidOffset   ErrorCode = "INVALID_OFFSET"
	CodeNoSlot          ErrorCode = "NO_SLOT"
	CodeInvalidCooldown ErrorCode = "INVALID_COOLDOWN"
	CodeNoChannel       ErrorCode = "NO_CHANNEL"
	CodeInvalidChannel  ErrorCode = "INVALID_CHANNEL"
	CodeInvalidMode     ErrorCode = "INVALID_MODE"
	CodeInvalidWeight   ErrorCode = "INVALID_WEIGHT"
	CodeRandomSource    ErrorCode = "INVALID_RANDOM_SOURCE"
)

// Error is the typed error returned by this package.
type Error struct {
	Code    ErrorCode
	Message string
	// RetryAfter, when non-zero, is the earliest time a slot may become free.
	RetryAfter time.Time
}

// Error implements error.
func (e *Error) Error() string {
	return fmt.Sprintf("amount:%s: %s", e.Code, e.Message)
}

// Is supports errors.Is by code.
func (e *Error) Is(target error) bool {
	var other *Error
	if errors.As(target, &other) {
		return e.Code == other.Code
	}
	return false
}

// ErrNoSlot is the sentinel for an exhausted tail-slot range. errors.Is works
// against it and against any *Error with CodeNoSlot.
var ErrNoSlot = &Error{Code: CodeNoSlot, Message: "no tail slot is available"}

// ErrNoChannel is the sentinel for an empty or all-zero-weight channel list.
var ErrNoChannel = &Error{Code: CodeNoChannel, Message: "no selectable channel"}

func newError(code ErrorCode, message string) *Error {
	return &Error{Code: code, Message: message}
}

// ValidateCents checks that cents is a positive integer amount within
// 1..MaxCents.
func ValidateCents(cents int64) error {
	if cents < MinCents || cents > MaxCents {
		return newError(CodeInvalidCents, "amount must be between 1 and 9,999,999,998 cents")
	}
	return nil
}

// Slot is a signed tail offset in cents: -10..+10 means -0.10..+0.10 yuan
// relative to the original price (negative offsets are the lucky-red-packet
// discount, positive offsets are a handling fee).
type Slot int

// Validate reports whether s is in -10..+10.
func (s Slot) Validate() error {
	if s < MinTailSlot || s > MaxTailSlot {
		return newError(CodeInvalidSlot, "tail slot must be between -10 and 10 cents")
	}
	return nil
}

// Valid reports whether s is in -10..+10.
func (s Slot) Valid() bool {
	return s >= MinTailSlot && s <= MaxTailSlot
}

// Allocation describes a chosen tail slot and the resulting payable amount.
type Allocation struct {
	Slot         Slot
	PayableCents int64
}

// SlotState describes whether a tail slot is currently in use and when it may
// be reused. A zero CooldownUntil means the slot is immediately reusable once
// InUse is false.
type SlotState struct {
	// InUse is true while an open order occupies the slot.
	InUse bool
	// CooldownUntil is the earliest instant the slot may be reused. It is
	// honored only when InUse is false; zero means no cooldown.
	CooldownUntil time.Time
}

// AvailableAt returns the earliest time the slot is reusable: for an open
// order this is the end of its occupancy; for a released slot this is
// max(now, CooldownUntil). It returns the zero time when the slot is already
// available now.
func (s SlotState) AvailableAt(now time.Time) time.Time {
	if s.InUse {
		// An in-use slot cannot be assigned until the caller releases it;
		// cooldown may still extend the block. There is no known release time,
		// so report no finite availability.
		return time.Time{}
	}
	if s.CooldownUntil.After(now) {
		return s.CooldownUntil
	}
	return time.Time{}
}

// OccupiedSet is a map from slot to state. Missing slots are free.
type OccupiedSet map[Slot]SlotState

// AssignInput describes one tail-slot allocation request.
type AssignInput struct {
	// BaseCents is the original price in cents.
	BaseCents int64
	// MaxOffset is the magnitude of the tail-slot range: scanning considers
	// -MaxOffset..-1, then 0 (only when AllowZeroOffset is set), then
	// +1..+MaxOffset. It must be 1..10. Zero (the Go zero value) defaults to
	// MaxTailSlot for backward compatibility. Set MaxOffset=MaxOffsetZeroOnly
	// together with AllowZeroOffset=true to allow only offset 0.
	MaxOffset Slot
	// AllowZeroOffset permits slot 0 (payable == base). When false, slot 0 is
	// skipped. Slot 0 participates in Occupied bookkeeping like every other
	// slot whenever it is scanned.
	AllowZeroOffset bool
	// Occupied maps each used or cooling-down slot (including slot 0 when
	// AllowZeroOffset is set) to its state.
	Occupied OccupiedSet
	// Now is the current time used for cooldown comparisons.
	Now time.Time
}

// AssignCandidate selects the preferred available tail offset: negative
// offsets first (-1, -2, ..., -MaxOffset; systematically the largest discount
// first, mirroring the "lucky red packet" rule), then slot 0 when
// AllowZeroOffset is set, then positive offsets (+1, ..., +MaxOffset).
// Slots that are InUse are skipped. Slots whose CooldownUntil is after Now are
// skipped and recorded so an exhausted result reports the earliest RetryAfter.
// Negative slots that would push the payable below MinCents (1) and positive
// slots that would exceed MaxPayableCents are skipped. On exhaustion the error
// is *Error with CodeNoSlot and a non-zero RetryAfter when any skipped slot was
// cooling down; for in-use slots the caller must release them, so RetryAfter
// is zero.
func AssignCandidate(input AssignInput) (Allocation, error) {
	if err := ValidateCents(input.BaseCents); err != nil {
		return Allocation{}, err
	}
	maxOffset := input.MaxOffset
	zeroOnly := false
	if maxOffset == MaxOffsetZeroOnly {
		if !input.AllowZeroOffset {
			return Allocation{}, newError(CodeInvalidOffset, "zero-offset-only range requires AllowZeroOffset")
		}
		maxOffset = 0
		zeroOnly = true
	} else if maxOffset == 0 {
		maxOffset = MaxTailSlot
	}
	if !zeroOnly && (maxOffset < 1 || maxOffset > MaxTailSlot) {
		return Allocation{}, newError(CodeInvalidOffset, "maximum offset must be between 1 and 10")
	}
	// Cap the positive bound so base + offset never exceeds MaxPayableCents.
	posMax := int64(maxOffset)
	if !zeroOnly && posMax > MaxPayableCents-input.BaseCents {
		posMax = MaxPayableCents - input.BaseCents
		if posMax < 0 {
			posMax = 0
		}
	}
	// Cap the negative bound so base + offset never drops below MinCents.
	negMax := int64(maxOffset)
	if negMax > input.BaseCents-MinCents {
		negMax = input.BaseCents - MinCents
	}
	if negMax < 0 {
		negMax = 0
	}
	var earliest time.Time
	var hasEarliest bool
	trySlot := func(slot Slot) (Allocation, bool) {
		state, tracked := input.Occupied[slot]
		if !tracked {
			return Allocation{Slot: slot, PayableCents: input.BaseCents + int64(slot)}, true
		}
		if state.InUse {
			return Allocation{}, false
		}
		if state.CooldownUntil.After(input.Now) {
			if !hasEarliest || state.CooldownUntil.Before(earliest) {
				earliest = state.CooldownUntil
				hasEarliest = true
			}
			return Allocation{}, false
		}
		return Allocation{Slot: slot, PayableCents: input.BaseCents + int64(slot)}, true
	}
	if zeroOnly {
		if alloc, ok := trySlot(0); ok {
			return alloc, nil
		}
	} else {
		for mag := int64(1); mag <= negMax; mag++ {
			if alloc, ok := trySlot(Slot(-mag)); ok {
				return alloc, nil
			}
		}
		if input.AllowZeroOffset {
			if alloc, ok := trySlot(0); ok {
				return alloc, nil
			}
		}
		for mag := int64(1); mag <= posMax; mag++ {
			if alloc, ok := trySlot(Slot(mag)); ok {
				return alloc, nil
			}
		}
	}
	err := &Error{Code: CodeNoSlot, Message: "all tail slots in range are occupied or cooling down"}
	if hasEarliest {
		err.RetryAfter = earliest
	}
	return Allocation{}, err
}

// NextSlot picks the preferred available signed slot for the given occupied
// set and current time. It is shorthand for AssignCandidate with BaseCents=1,
// MaxOffset=MaxTailSlot and AllowZeroOffset=false (negative slots cannot
// apply to BaseCents=1, so it yields +1..+10), and the returned Allocation
// carries PayableCents=1+slot.
func NextSlot(occupied OccupiedSet, now time.Time) (Slot, error) {
	allocation, err := AssignCandidate(AssignInput{BaseCents: 1, MaxOffset: MaxTailSlot, Occupied: occupied, Now: now})
	if err != nil {
		return 0, err
	}
	return allocation.Slot, nil
}

// CooldownUntil returns endedAt + cooldown, validating that endedAt is not
// zero and that cooldown is non-negative and at most MaxCooldown. It does not
// impose MinCooldown, so a zero cooldown is allowed for callers that disable
// reuse protection.
func CooldownUntil(endedAt time.Time, cooldown time.Duration) (time.Time, error) {
	if endedAt.IsZero() {
		return time.Time{}, newError(CodeInvalidCooldown, "end time must not be zero")
	}
	if cooldown < 0 || cooldown > MaxCooldown {
		return time.Time{}, newError(CodeInvalidCooldown, "cooldown must be between 0 and 3600 seconds")
	}
	return endedAt.Add(cooldown), nil
}

// ValidateCooldown checks a configured cooldown against the PerPay range
// MinCooldown..MaxCooldown.
func ValidateCooldown(cooldown time.Duration) error {
	if cooldown < MinCooldown || cooldown > MaxCooldown {
		return newError(CodeInvalidCooldown, "cooldown must be between 60 and 3600 seconds")
	}
	return nil
}

// ReleaseState computes the slot state after an order ends: InUse becomes
// false and CooldownUntil is endedAt + cooldown. For an expiry that is
// reported late, pass the order's actual end time (expiresAt), never the
// sweep time, so the cooldown is not restarted.
func ReleaseState(endedAt time.Time, cooldown time.Duration) (SlotState, error) {
	until, err := CooldownUntil(endedAt, cooldown)
	if err != nil {
		return SlotState{}, err
	}
	return SlotState{InUse: false, CooldownUntil: until}, nil
}

// Mode is a channel selection mode.
type Mode string

// Supported channel selection modes.
const (
	// ModeFixed selects the first eligible channel.
	ModeFixed Mode = "fixed"
	// ModeRandom selects uniformly among eligible channels.
	ModeRandom Mode = "random"
	// ModeWeighted selects proportionally to each channel's positive weight.
	ModeWeighted Mode = "weighted"
)

// ChannelWeight is a channel code and its positive selection weight.
type ChannelWeight struct {
	Code   string
	Weight int64
}

// Rand is the injectable random source. Int63n(n) must return a value in
// [0, n) for n > 0, or an error. Signatures and behavior are deterministic
// when a deterministic implementation is injected.
type Rand interface {
	Int63n(n int64) (int64, error)
}

// SelectChannel chooses one channel from channels according to mode.
//
// Rules:
//   - Channels with Weight <= 0 never take part in any mode. A negative
//     weight is rejected as invalid.
//   - Empty codes are rejected.
//   - No eligible channel (empty list, or every weight <= 0) returns
//     ErrNoChannel.
//   - ModeFixed returns the first eligible channel in input order without
//     consulting rng.
//   - ModeRandom treats every eligible channel as weight 1 and selects
//     uniformly. A single eligible channel is returned without consulting
//     rng.
//   - ModeWeighted selects proportionally to weights via rng.Int63n(total);
//     the winner is the first channel whose cumulative weight exceeds the
//     drawn value. A single eligible channel is returned without consulting
//     rng.
//   - An unknown mode returns CodeInvalidMode.
//   - Total weight overflowing int64 returns CodeInvalidWeight.
func SelectChannel(mode Mode, channels []ChannelWeight, rng Rand) (ChannelWeight, error) {
	switch mode {
	case ModeFixed, ModeRandom, ModeWeighted:
	default:
		return ChannelWeight{}, newError(CodeInvalidMode, "mode must be fixed, random or weighted")
	}
	eligible := make([]ChannelWeight, 0, len(channels))
	seen := make(map[string]struct{}, len(channels))
	for _, channel := range channels {
		if channel.Code == "" {
			return ChannelWeight{}, newError(CodeInvalidChannel, "channel code must be non-empty")
		}
		if channel.Weight < 0 {
			return ChannelWeight{}, newError(CodeInvalidWeight, "channel weight must not be negative")
		}
		if _, duplicate := seen[channel.Code]; duplicate {
			return ChannelWeight{}, newError(CodeInvalidChannel, "channel codes must be unique")
		}
		seen[channel.Code] = struct{}{}
		if channel.Weight == 0 {
			continue
		}
		eligible = append(eligible, channel)
	}
	if len(eligible) == 0 {
		return ChannelWeight{}, ErrNoChannel
	}
	if mode == ModeFixed {
		return eligible[0], nil
	}
	if rng == nil {
		return ChannelWeight{}, newError(CodeRandomSource, "a random source is required for random selection")
	}
	if len(eligible) == 1 {
		return eligible[0], nil
	}
	var total int64
	if mode == ModeRandom {
		total = int64(len(eligible))
	} else {
		total = 0
		for _, channel := range eligible {
			if channel.Weight > (1<<63-1)-total {
				return ChannelWeight{}, newError(CodeInvalidWeight, "total channel weight overflows int64")
			}
			total += channel.Weight
		}
	}
	draw, err := rng.Int63n(total)
	if err != nil {
		return ChannelWeight{}, newError(CodeRandomSource, "random source returned an error")
	}
	if draw < 0 || draw >= total {
		return ChannelWeight{}, newError(CodeRandomSource, "random source returned a value outside [0, n)")
	}
	if mode == ModeRandom {
		return eligible[draw], nil
	}
	accumulated := int64(0)
	for _, channel := range eligible {
		accumulated += channel.Weight
		if draw < accumulated {
			return channel, nil
		}
	}
	// Unreachable because draw < total, but keep a defined error.
	return ChannelWeight{}, newError(CodeRandomSource, "weighted draw fell outside the total weight")
}

// ChannelOrder returns the eligible channel codes in input order (the same
// order ModeFixed selects from), useful for templating or assertions. It
// applies the same validation as SelectChannel.
func ChannelOrder(channels []ChannelWeight) ([]string, error) {
	seen := make(map[string]struct{}, len(channels))
	codes := make([]string, 0, len(channels))
	for _, channel := range channels {
		if channel.Code == "" {
			return nil, newError(CodeInvalidChannel, "channel code must be non-empty")
		}
		if channel.Weight < 0 {
			return nil, newError(CodeInvalidWeight, "channel weight must not be negative")
		}
		if _, duplicate := seen[channel.Code]; duplicate {
			return nil, newError(CodeInvalidChannel, "channel codes must be unique")
		}
		seen[channel.Code] = struct{}{}
		if channel.Weight > 0 {
			codes = append(codes, channel.Code)
		}
	}
	return codes, nil
}
