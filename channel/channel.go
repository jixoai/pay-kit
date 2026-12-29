// Package channel defines the adapter contract for payment channels. It
// contains only interfaces, DTOs, and a code registry; it performs no I/O,
// binds no HTTP routes, and stores no data.
//
// Two channel shapes are distinguished:
//
//   - StaticQRReconciler: a static collection code plus server-side ledger
//     polling. Orders are matched by amount tail slot and time window; the
//     channel declares page-query and reconciliation inputs and outputs.
//   - MerchantTradeGateway: a merchant API that creates a trade dynamically
//     (for example Alipay trade.precreate) and receives asynchronous
//     notifications.
//
// Upper layers do not branch on channel type; they read Capabilities.
package channel

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// CodePattern is the required channel code format:
// ^[a-z][a-z0-9_-]{1,63}$ (2 to 64 characters, lowercase ASCII).
var CodePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)

// Validity reports whether a channel code matches CodePattern.
func Validity(code string) bool {
	return CodePattern.MatchString(code)
}

// ErrorCode identifies a channel registry failure.
type ErrorCode string

// Error codes.
const (
	CodeInvalidCode       ErrorCode = "INVALID_CODE"
	CodeDuplicateCode     ErrorCode = "DUPLICATE_CODE"
	CodeEmptyCapabilities ErrorCode = "EMPTY_CAPABILITIES"
	CodeInvalidCapability ErrorCode = "INVALID_CAPABILITY"
	CodeNotFound          ErrorCode = "NOT_FOUND"
	CodeInvalidConfig     ErrorCode = "INVALID_CONFIG_FIELD"
)

// Error is the typed error returned by this package.
type Error struct {
	Code    ErrorCode
	Message string
}

// Error implements error.
func (e *Error) Error() string {
	return fmt.Sprintf("channel:%s: %s", e.Code, e.Message)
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

// Capabilities declares which operations a channel supports. Supported should
// be true for any operation listed in Notes or Details.
type Capabilities struct {
	Create    bool
	Query     bool
	Close     bool
	Refund    bool
	Notify    bool
	Reconcile bool
	// Details is optional human-readable notes keyed by operation name.
	Details map[string]string
}

// Empty reports whether no operation at all is declared.
func (c Capabilities) Empty() bool {
	return !c.Create && !c.Query && !c.Close && !c.Refund && !c.Notify && !c.Reconcile
}

// Validate checks capability consistency: details may only mention declared
// operations, and at least one operation must be supported. A detail entry for
// an unsupported operation is rejected only when its text is non-empty; an
// empty string is allowed. A StaticQRReconciler channel normally declares Query
// and/or Reconcile; this is not enforced here to keep the contract open.
func (c Capabilities) Validate() error {
	if c.Empty() {
		return newError(CodeEmptyCapabilities, "channel must support at least one operation")
	}
	known := map[string]bool{
		"create": c.Create, "query": c.Query, "close": c.Close,
		"refund": c.Refund, "notify": c.Notify, "reconcile": c.Reconcile,
	}
	for name, detail := range c.Details {
		supported, ok := known[name]
		if !ok {
			return newError(CodeInvalidCapability, "capability detail key must be create, query, close, refund, notify or reconcile")
		}
		if !supported && strings.TrimSpace(detail) != "" {
			return newError(CodeInvalidCapability, "capability detail is set for an unsupported operation")
		}
	}
	return nil
}

// FieldType is the input type of a configuration field.
type FieldType string

// Configuration field types.
const (
	FieldText   FieldType = "text"
	FieldURL    FieldType = "url"
	FieldSecret FieldType = "secret"
	FieldInt    FieldType = "int"
	FieldBool   FieldType = "bool"
)

// ConfigField describes one adapter configuration input. Secret fields must
// be stored encrypted outside this package and never rendered back in clear.
type ConfigField struct {
	Key      string
	Label    string
	Type     FieldType
	Required bool
	Secret   bool
}

// ValidateConfigFields checks keys, types, and label presence. Secret=true is
// only meaningful for FieldSecret.
func ValidateConfigFields(fields []ConfigField) error {
	seen := make(map[string]struct{}, len(fields))
	for _, field := range fields {
		if field.Key == "" {
			return newError(CodeInvalidConfig, "config field key must not be empty")
		}
		if _, duplicate := seen[field.Key]; duplicate {
			return newError(CodeInvalidConfig, "config field keys must be unique")
		}
		seen[field.Key] = struct{}{}
		if strings.TrimSpace(field.Label) == "" {
			return newError(CodeInvalidConfig, "config field label must not be empty")
		}
		switch field.Type {
		case FieldText, FieldURL, FieldSecret, FieldInt, FieldBool:
		default:
			return newError(CodeInvalidConfig, "config field type is not supported")
		}
	}
	return nil
}

// Money is an integer-cent amount in CNY. The protocol layer converts to and
// from decimal strings at the boundary.
type Money struct {
	Cents int64
}

// CreatePaymentRequest asks a gateway to create a dynamic trade.
type CreatePaymentRequest struct {
	MerchantOrderNo string
	AmountCents     int64
	Subject         string
	NotifyURL       string
	ReturnURL       string
	// Param is an optional opaque pass-through value.
	Param string
	// ExpiresAt is the optional expiry as a Unix-second timestamp; zero means
	// the gateway default.
	ExpiresAtUnix int64
}

// CreatePaymentResponse is the gateway result for a created trade.
type CreatePaymentResponse struct {
	// ChannelTradeNo is the gateway's trade identifier, if assigned.
	ChannelTradeNo string
	// PayURL is a checkout URL for browser redirects.
	PayURL string
	// QRCode is a QR payload for scan-to-pay flows.
	QRCode string
	// Raw is the adapter-specific response, kept opaque for callers.
	Raw map[string]string
}

// QueryPaymentRequest asks for the current channel state of a trade.
type QueryPaymentRequest struct {
	MerchantOrderNo string
	ChannelTradeNo  string
}

// PaymentStatus is the normalized channel-side payment state.
type PaymentStatus string

// Payment states.
const (
	StatusUnpaid    PaymentStatus = "UNPAID"
	StatusConfirmed PaymentStatus = "CONFIRMED"
	StatusClosed    PaymentStatus = "CLOSED"
	StatusNotFound  PaymentStatus = "NOT_FOUND"
	StatusUnknown   PaymentStatus = "UNKNOWN"
)

// QueryPaymentResponse is the gateway result for a query.
type QueryPaymentResponse struct {
	Status PaymentStatus
	// PaidCents is the amount reported by the channel, when known.
	PaidCents int64
	// ChannelTradeNo echoes the gateway trade identifier.
	ChannelTradeNo string
	// PaidAtUnix is the payment time in Unix seconds, when reported.
	PaidAtUnix int64
	Raw        map[string]string
}

// ClosePaymentRequest asks to close an open trade.
type ClosePaymentRequest struct {
	MerchantOrderNo string
	ChannelTradeNo  string
}

// ClosePaymentResponse reports a close attempt.
type ClosePaymentResponse struct {
	Closed bool
	Raw    map[string]string
}

// CallbackRequest is the raw inbound notification presented for verification.
// Transport parsing (headers, query, body) belongs to the caller; this struct
// carries the exact bytes so verification stays byte-exact.
type CallbackRequest struct {
	// Method is the HTTP method in uppercase, if known.
	Method string
	// Headers may contain multiple values per name (case-insensitive names).
	Headers map[string][]string
	// Query is the raw query string without the leading "?".
	Query string
	// Body is the exact raw request body.
	Body []byte
	// ContentType is the request Content-Type header value, if any.
	ContentType string
}

// CallbackResult is the normalized notification after verification.
type CallbackResult struct {
	Verified        bool
	MerchantOrderNo string
	ChannelTradeNo  string
	PaidCents       int64
	// Raw fields are adapter-specific verified values.
	Raw map[string]string
}

// CallbackVerifier verifies inbound channel notifications.
type CallbackVerifier interface {
	VerifyCallback(request CallbackRequest) (CallbackResult, error)
}

// PaymentGateway is the dynamic-order contract implemented by
// MerchantTradeGateway channels.
type PaymentGateway interface {
	CreatePayment(request CreatePaymentRequest) (CreatePaymentResponse, error)
	QueryPayment(request QueryPaymentRequest) (QueryPaymentResponse, error)
	ClosePayment(request ClosePaymentRequest) (ClosePaymentResponse, error)
}

// NotificationAck is the acknowledgement a channel expects after a verified
// callback. Transport is the caller's concern.
type NotificationAck struct {
	// ContentType is the response media type, for example text/plain or
	// application/json.
	ContentType string
	// Body is the exact response body.
	Body []byte
}

// Channel is the common adapter contract. Every channel exposes identity,
// capabilities, configuration fields, and a callback verifier; dynamic
// gateways additionally implement PaymentGateway, and static-code channels
// implement StaticQRReconciler.
type Channel interface {
	// Code is the registry code matching CodePattern.
	Code() string
	// Name is the human-readable channel name.
	Name() string
	// Capabilities declares supported operations.
	Capabilities() Capabilities
	// ConfigFields declares the configuration inputs.
	ConfigFields() []ConfigField
	CallbackVerifier
}

// MerchantTradeGateway groups the dynamic-order interface and notification
// acknowledgement policy. It is implemented by channels that call a merchant
// API to create trades.
type MerchantTradeGateway interface {
	Channel
	PaymentGateway
	// Ack returns the response the channel expects for a delivered callback.
	Ack(result CallbackResult) NotificationAck
}

// LedgerQuery describes one server-side ledger page request for a static
// collection code channel (for example Alipay alipay.data.bill.accountlog.query).
type LedgerQuery struct {
	// BillDate is the ledger day in YYYY-MM-DD form, in the channel's
	// timezone, when required by the provider.
	BillDate string
	// PageNo starts at 1.
	PageNo int
	// PageSize is the requested page size, 1..500.
	PageSize int
	// Cursor is an opaque provider cursor, when cursor pagination is used.
	Cursor string
}

// LedgerEntry is one normalized ledger row.
type LedgerEntry struct {
	// ProviderEntryID uniquely identifies the row at the provider.
	ProviderEntryID string
	// AmountCents is the signed amount: positive for credit, negative for
	// debit.
	AmountCents int64
	// Direction is "CREDIT" or "DEBIT".
	Direction string
	// OccurredAtUnix is the provider's transaction time in Unix seconds.
	OccurredAtUnix int64
	// Memo is optional free text.
	Memo string
	// Raw keeps provider-specific fields.
	Raw map[string]string
}

// LedgerPage is one page of ledger rows.
type LedgerPage struct {
	Entries    []LedgerEntry
	HasMore    bool
	NextCursor string
	Raw        map[string]string
}

// LedgerQueryResult is the low-level result of a ledger page fetch.
type LedgerQueryResult struct {
	Page       LedgerPage
	HTTPStatus int
	Raw        map[string]string
}

// ReconcileRequest asks a static-code channel to fetch ledger pages for a
// date range. The matcher (tail slot + time window) lives in the caller.
type ReconcileRequest struct {
	// StartUnix and EndUnix bound the provider transaction time, inclusive.
	StartUnix int64
	EndUnix   int64
	// BillDate is an optional provider ledger day (YYYY-MM-DD).
	BillDate string
	// PageNo and PageSize request a specific page; PageSize 0 means default.
	PageNo   int
	PageSize int
}

// ReconcileResult carries fetched ledger entries for the requested range.
type ReconcileResult struct {
	Entries []LedgerEntry
	HasMore bool
	Raw     map[string]string
}

// StaticQRReconciler is the static-collection-code contract: a server-side
// ledger page query and a reconciliation call that fetches entries. It does
// not create trades; orders are paid by scanning the static code and matched
// by the caller using tail-slot and time-window rules.
type StaticQRReconciler interface {
	Channel
	// QueryLedgerPage fetches one page of provider ledger rows.
	QueryLedgerPage(query LedgerQuery) (LedgerQueryResult, error)
	// Reconcile fetches ledger rows for a range, following pagination as
	// needed until HasMore is false or a page cap is reached.
	Reconcile(request ReconcileRequest) (ReconcileResult, error)
}

// Adapter bundles the two channel shapes for registration.
type Adapter struct {
	// Channel provides identity, capabilities, configuration fields and
	// callback verification.
	Channel Channel
	// Gateway is non-nil for dynamic-order merchant gateways.
	Gateway PaymentGateway
	// Acker is non-nil for dynamic-order merchant gateways.
	Acker func(result CallbackResult) NotificationAck
	// Reconciler is non-nil for static-code ledger channels.
	Reconciler StaticQRReconciler
}

// Registry holds channel factories by code and rejects duplicate or
// capability-less registrations. It stores no HTTP routes or configuration
// values. The zero value is ready for use: Register lazily initializes the
// internal map. Registry is not safe for concurrent mutation; callers normally
// build it once at startup.
type Registry struct {
	entries map[string]Registration
	order   []string
}

// Registration is a stored registry entry.
type Registration struct {
	Code         string
	Adapter      Adapter
	Capabilities Capabilities
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{entries: make(map[string]Registration)}
}

// Register validates and adds an adapter. It rejects invalid codes, duplicate
// codes, empty capabilities, inconsistent capability details, and adapters
// that declare neither a gateway nor a reconciler.
func (r *Registry) Register(adapter Adapter) error {
	if r.entries == nil {
		r.entries = make(map[string]Registration)
	}
	if adapter.Channel == nil {
		return newError(CodeInvalidCode, "adapter channel is nil")
	}
	code := adapter.Channel.Code()
	if !Validity(code) {
		return newError(CodeInvalidCode, "channel code must match ^[a-z][a-z0-9_-]{1,63}$")
	}
	if _, exists := r.entries[code]; exists {
		return newError(CodeDuplicateCode, "channel code is already registered")
	}
	capabilities := adapter.Channel.Capabilities()
	if err := capabilities.Validate(); err != nil {
		return err
	}
	if err := ValidateConfigFields(adapter.Channel.ConfigFields()); err != nil {
		return err
	}
	if adapter.Gateway == nil && adapter.Reconciler == nil {
		return newError(CodeInvalidCapability, "adapter must provide a PaymentGateway or a StaticQRReconciler")
	}
	if capabilities.Create && adapter.Gateway == nil {
		return newError(CodeInvalidCapability, "create capability requires a PaymentGateway")
	}
	if adapter.Gateway != nil && (adapter.Acker == nil) && capabilities.Notify {
		return newError(CodeInvalidCapability, "notify capability on a gateway requires an Acker")
	}
	r.entries[code] = Registration{Code: code, Adapter: adapter, Capabilities: capabilities}
	r.order = append(r.order, code)
	return nil
}

// Get returns the registration for code.
func (r *Registry) Get(code string) (Registration, bool) {
	entry, ok := r.entries[code]
	return entry, ok
}

// Require returns the registration for code or a typed not-found error.
func (r *Registry) Require(code string) (Registration, error) {
	if entry, ok := r.entries[code]; ok {
		return entry, nil
	}
	return Registration{}, newError(CodeNotFound, "channel code is not registered")
}

// Codes returns registered codes in registration order.
func (r *Registry) Codes() []string {
	return append([]string(nil), r.order...)
}

// Len returns the number of registered channels.
func (r *Registry) Len() int {
	return len(r.entries)
}
