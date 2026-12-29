// Package epay implements the EasyPay (易支付) V1 and V2 wire protocol:
// strict form parsing, V1 MD5 and V2 RSA-SHA256 signatures, money conversion
// between yuan strings and integer cents, callback field whitelists, and
// signed notification construction.
//
// # Signing content rules
//
// Both protocols sort parameter names by UTF-8 byte order (Go string order)
// and join "key=value" pairs with "&". Values are used as decoded form values
// and are not URL-encoded a second time. The keys "sign" and "sign_type" are
// always excluded.
//
// V1 (MD5): only the exact empty string "" is skipped (PerPay's PHP SDK V1
// rule). Values containing spaces such as " " and "0" are kept. The content
// is concatenated directly with the merchant key and hashed with MD5,
// producing 32 lowercase hex characters. sign_type is "MD5".
//
// V2 (RSA-SHA256): values consisting only of PHP trim characters
// \x00 \x09 \x0a \x0b \x0d \x20 are skipped (PerPay's PHP_EMPTY rule), while
// "0" is kept. The UTF-8 content is signed with RSA PKCS#1 v1.5 / SHA-256
// (key at least 2048 bits) and the signature is encoded with standard
// base64. sign_type is "RSA". The 10-digit Unix-second timestamp (accepted
// within ±300 seconds) is part of the signed content and is checked
// separately by AssertTimestamp and the notification verifiers.
//
// Null/undefined and object/array values (for example list response fields
// such as "data") are skipped when signing scalar response maps; see
// SigningContentValues.
package epay

import (
	"errors"
	"fmt"
)

// ErrorCode is a protocol-level error code.
type ErrorCode string

// Error codes.
const (
	CodeInvalidParameters ErrorCode = "invalid_parameters"
	CodeInvalidParameter  ErrorCode = "invalid_parameter"
	CodeMissingParameter  ErrorCode = "missing_parameter"
	CodeInvalidMoney      ErrorCode = "invalid_money"
	CodeInvalidKey        ErrorCode = "invalid_key"
	CodeInvalidTimestamp  ErrorCode = "invalid_timestamp"
	CodeInvalidReturnURL  ErrorCode = "invalid_return_url"
	CodeSignatureInvalid  ErrorCode = "signature_invalid"
	CodeUnsupportedType   ErrorCode = "unsupported_payment_type"
	CodeUnsupportedMethod ErrorCode = "unsupported_method"
	CodeInvalidOrderNo    ErrorCode = "invalid_out_trade_no"
)

// Error is the typed error returned by this package. Messages do not contain
// secrets, signatures, or raw caller values.
type Error struct {
	Code    ErrorCode
	Message string
}

// Error implements error.
func (e *Error) Error() string {
	return fmt.Sprintf("epay:%s: %s", e.Code, e.Message)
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

// Protocol identifies an EasyPay protocol version.
type Protocol string

// Protocol values.
const (
	ProtocolV1 Protocol = "epay_v1"
	ProtocolV2 Protocol = "epay_v2"
)

// Params is a decoded set of form parameters. Keys are unique by construction
// after Parse.
type Params map[string]string

// CreateFields is the whitelist of standard EasyPay parameters accepted on
// order creation endpoints (EPAY_CREATE_PARAMETERS in PerPay).
var CreateFields = []string{
	"pid", "type", "method", "out_trade_no", "notify_url", "return_url",
	"name", "money", "sitename", "clientip", "device", "param",
	"timestamp", "sign", "sign_type",
	"channel_id", "auth_code", "sub_openid", "sub_appid", "biz_content",
}

// NotificationFields is the whitelist of fields that may appear in an
// EasyPay payment notification (EPAY_NOTIFICATION_FIELDS in PerPay).
var NotificationFields = []string{
	"pid", "trade_no", "out_trade_no", "api_trade_no", "type", "trade_status",
	"addtime", "endtime", "name", "money", "param", "buyer", "timestamp", "sign", "sign_type",
}

// CallbackReservedFields lists notification fields plus other EasyPay
// parameters that must not be pre-seeded by a caller-supplied callback URL
// query string.
var CallbackReservedFields = []string{
	"pid", "trade_no", "out_trade_no", "api_trade_no", "type", "trade_status",
	"addtime", "endtime", "name", "money", "param", "buyer", "timestamp", "sign", "sign_type",
	"notify_url", "return_url", "sitename", "sub_appid", "sub_openid",
}

// IsNotificationField reports whether name is in NotificationFields.
func IsNotificationField(name string) bool { return inList(NotificationFields, name) }

// IsCreateField reports whether name is in CreateFields.
func IsCreateField(name string) bool { return inList(CreateFields, name) }

func inList(list []string, name string) bool {
	for _, item := range list {
		if item == name {
			return true
		}
	}
	return false
}

// ValidateWhitelist rejects any parameter name not present in allowed. An
// empty allowed list rejects every parameter.
func ValidateWhitelist(params Params, allowed []string) error {
	for name := range params {
		if !inList(allowed, name) {
			return newError(CodeInvalidParameters, "parameter name is not in the allowed field set")
		}
	}
	return nil
}

// ValidateNotificationFields rejects any key outside NotificationFields.
func ValidateNotificationFields(params Params) error {
	return ValidateWhitelist(params, NotificationFields)
}

// ValidateCreateFields rejects any key outside CreateFields.
func ValidateCreateFields(params Params) error {
	return ValidateWhitelist(params, CreateFields)
}
