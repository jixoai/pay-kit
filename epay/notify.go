package epay

import (
	"crypto/rsa"
	"strconv"
	"strings"
	"time"
)

// NotificationOrder describes the order fields used to build a signed
// EasyPay notification or browser return. MoneyCents is always the original
// requested price ("money"), never the payable amount with a tail offset.
type NotificationOrder struct {
	PID        string
	TradeNo    string
	OutTradeNo string
	Name       string
	MoneyCents int64
	Param      *string
	APITradeNo string
	Buyer      string
	AddTime    string
	EndTime    string
}

// BuildNotification builds the notification field set and signs it: V1 with
// v1Key (MD5), V2 with v2Key (RSA-SHA256). For V2, timestamp is set to
// int(now.Unix()) and sign_type to "RSA"; for V1 sign_type is "MD5" and v2Key
// is ignored.
func BuildNotification(order NotificationOrder, protocol Protocol, v1Key string, v2Key *rsa.PrivateKey, now time.Time) (Params, error) {
	params, err := buildUnsignedNotification(order, protocol, now)
	if err != nil {
		return nil, err
	}
	switch protocol {
	case ProtocolV1:
		if v1Key == "" {
			return nil, newError(CodeInvalidKey, "V1 merchant key is required")
		}
		sign, err := SignV1(params, v1Key)
		if err != nil {
			return nil, err
		}
		params["sign"] = sign
	case ProtocolV2:
		sign, err := SignV2(params, v2Key)
		if err != nil {
			return nil, err
		}
		params["sign"] = sign
	default:
		return nil, newError(CodeInvalidParameters, "unknown EasyPay protocol")
	}
	return params, nil
}

// BuildUnsignedNotification returns the notification fields without a
// signature. It mirrors PerPay's buildUnsignedEpayNotification.
func BuildUnsignedNotification(order NotificationOrder, protocol Protocol, now time.Time) (Params, error) {
	return buildUnsignedNotification(order, protocol, now)
}

func buildUnsignedNotification(order NotificationOrder, protocol Protocol, now time.Time) (Params, error) {
	if protocol != ProtocolV1 && protocol != ProtocolV2 {
		return nil, newError(CodeInvalidParameters, "unknown EasyPay protocol")
	}
	money, err := MoneyFromCents(order.MoneyCents)
	if err != nil {
		return nil, err
	}
	if order.PID == "" || order.TradeNo == "" || order.OutTradeNo == "" || order.Name == "" {
		return nil, newError(CodeMissingParameter, "notification requires pid, trade_no, out_trade_no and name")
	}
	result := Params{
		"pid":          order.PID,
		"trade_no":     order.TradeNo,
		"out_trade_no": order.OutTradeNo,
		"type":         "alipay",
		"trade_status": "TRADE_SUCCESS",
		"name":         order.Name,
		"money":        money,
	}
	if order.Param != nil {
		result["param"] = *order.Param
	}
	if protocol == ProtocolV2 {
		if order.APITradeNo != "" {
			result["api_trade_no"] = order.APITradeNo
		}
		if order.Buyer != "" {
			result["buyer"] = order.Buyer
		}
		if order.AddTime != "" {
			result["addtime"] = order.AddTime
		}
		if order.EndTime != "" {
			result["endtime"] = order.EndTime
		}
		result["timestamp"] = strconv.FormatInt(now.Unix(), 10)
		result["sign_type"] = "RSA"
	} else {
		result["sign_type"] = "MD5"
	}
	return result, nil
}

// NotifyExpectation is an optional set of expected values checked after the
// signature. Zero values are not checked.
type NotifyExpectation struct {
	PID        string
	OutTradeNo string
	MoneyCents int64
}

// VerifyResult is the verified notification material.
type VerifyResult struct {
	Params     Params
	MoneyCents int64
	TradeNo    string
	OutTradeNo string
	PID        string
}

// VerifyNotify validates an incoming EasyPay notification: field whitelist,
// signature (V1 MD5 with v1Key, or V2 RSA-SHA256 with v2PublicKey), V2
// timestamp window (±300 seconds from now), and the required business fields
// pid, type=alipay, trade_status=TRADE_SUCCESS, trade_no, out_trade_no and a
// valid money value. It returns the decoded original price in cents. Callers
// must still compare the pid, out_trade_no and money against their own order.
func VerifyNotify(params Params, protocol Protocol, v1Key string, v2PublicKey *rsa.PublicKey, now time.Time, expect *NotifyExpectation) (VerifyResult, error) {
	if err := ValidateNotificationFields(params); err != nil {
		return VerifyResult{}, err
	}
	switch protocol {
	case ProtocolV1:
		if v1Key == "" || !VerifyV1(params, v1Key) {
			return VerifyResult{}, newError(CodeSignatureInvalid, "notification signature is invalid")
		}
	case ProtocolV2:
		if err := AssertTimestamp(params, now); err != nil {
			return VerifyResult{}, err
		}
		if !VerifyV2(params, v2PublicKey) {
			return VerifyResult{}, newError(CodeSignatureInvalid, "notification signature is invalid")
		}
	default:
		return VerifyResult{}, newError(CodeInvalidParameters, "unknown EasyPay protocol")
	}
	pid := params["pid"]
	tradeNo := params["trade_no"]
	outTradeNo := params["out_trade_no"]
	if pid == "" || tradeNo == "" || outTradeNo == "" {
		return VerifyResult{}, newError(CodeMissingParameter, "notification is missing pid, trade_no or out_trade_no")
	}
	if params["type"] != "alipay" {
		return VerifyResult{}, newError(CodeUnsupportedType, "payment type must be alipay")
	}
	if params["trade_status"] != "TRADE_SUCCESS" {
		return VerifyResult{}, newError(CodeInvalidParameters, "trade_status must be TRADE_SUCCESS")
	}
	moneyCents, err := MoneyToCents(params["money"])
	if err != nil {
		return VerifyResult{}, err
	}
	if expect != nil {
		if expect.PID != "" && pid != expect.PID {
			return VerifyResult{}, newError(CodeInvalidParameters, "notification pid does not match")
		}
		if expect.OutTradeNo != "" && outTradeNo != expect.OutTradeNo {
			return VerifyResult{}, newError(CodeInvalidParameters, "notification out_trade_no does not match")
		}
		if expect.MoneyCents != 0 && moneyCents != expect.MoneyCents {
			return VerifyResult{}, newError(CodeInvalidMoney, "notification money does not match")
		}
	}
	return VerifyResult{Params: params, MoneyCents: moneyCents, TradeNo: tradeNo, OutTradeNo: outTradeNo, PID: pid}, nil
}

// SuccessAck reports whether an HTTP status and body constitute an EasyPay
// "success" acknowledgement: any 2xx status and a UTF-8 body whose trimmed
// text is exactly lowercase "success".
func SuccessAck(status int, body []byte) bool {
	if status < 200 || status > 299 {
		return false
	}
	return strings.TrimSpace(string(body)) == "success"
}

// CallbackFields returns a copy of the notification whitelist.
func CallbackFields() []string {
	return append([]string(nil), NotificationFields...)
}

// IsSuccessStatus reports whether status is 2xx.
func IsSuccessStatus(status int) bool { return status >= 200 && status <= 299 }
