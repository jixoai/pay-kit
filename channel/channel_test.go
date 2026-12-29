package channel_test

import (
	"errors"
	"testing"

	"github.com/jixoai/pay-kit/channel"
)

type staticChannel struct{}

func (staticChannel) Code() string { return "alipay_static" }
func (staticChannel) Name() string { return "Alipay Static" }
func (staticChannel) Capabilities() channel.Capabilities {
	return channel.Capabilities{Query: true, Reconcile: true, Details: map[string]string{"reconcile": "accountlog query"}}
}
func (staticChannel) ConfigFields() []channel.ConfigField {
	return []channel.ConfigField{
		{Key: "code_payload", Label: "Collection code", Type: channel.FieldURL, Required: true},
		{Key: "app_key", Label: "App key", Type: channel.FieldSecret, Required: true, Secret: true},
	}
}
func (staticChannel) VerifyCallback(channel.CallbackRequest) (channel.CallbackResult, error) {
	return channel.CallbackResult{}, errors.New("not supported")
}
func (staticChannel) QueryLedgerPage(query channel.LedgerQuery) (channel.LedgerQueryResult, error) {
	return channel.LedgerQueryResult{Page: channel.LedgerPage{Entries: []channel.LedgerEntry{{
		ProviderEntryID: "entry-1", AmountCents: 1003, Direction: "CREDIT", OccurredAtUnix: 1800000000,
	}}}}, nil
}
func (staticChannel) Reconcile(request channel.ReconcileRequest) (channel.ReconcileResult, error) {
	result, err := staticChannel{}.QueryLedgerPage(channel.LedgerQuery{PageNo: request.PageNo, PageSize: request.PageSize})
	return channel.ReconcileResult{Entries: result.Page.Entries, HasMore: result.Page.HasMore}, err
}

type gatewayChannel struct{}

func (gatewayChannel) Code() string { return "alipay_dynamic" }
func (gatewayChannel) Name() string { return "Alipay Dynamic" }
func (gatewayChannel) Capabilities() channel.Capabilities {
	return channel.Capabilities{Create: true, Query: true, Close: true, Notify: true}
}
func (gatewayChannel) ConfigFields() []channel.ConfigField {
	return []channel.ConfigField{{Key: "private_key", Label: "Private key", Type: channel.FieldSecret, Required: true, Secret: true}}
}
func (gatewayChannel) VerifyCallback(channel.CallbackRequest) (channel.CallbackResult, error) {
	return channel.CallbackResult{Verified: true, MerchantOrderNo: "SHOP-1", PaidCents: 1000}, nil
}
func (gatewayChannel) CreatePayment(request channel.CreatePaymentRequest) (channel.CreatePaymentResponse, error) {
	return channel.CreatePaymentResponse{ChannelTradeNo: "T1", QRCode: "https://qr.alipay.com/x"}, nil
}
func (gatewayChannel) QueryPayment(request channel.QueryPaymentRequest) (channel.QueryPaymentResponse, error) {
	return channel.QueryPaymentResponse{Status: channel.StatusConfirmed, PaidCents: 1000, ChannelTradeNo: "T1"}, nil
}
func (gatewayChannel) ClosePayment(request channel.ClosePaymentRequest) (channel.ClosePaymentResponse, error) {
	return channel.ClosePaymentResponse{Closed: true}, nil
}
func (gatewayChannel) Ack(channel.CallbackResult) channel.NotificationAck {
	return channel.NotificationAck{ContentType: "text/plain", Body: []byte("success")}
}

type minimalChannel struct {
	code string
	caps channel.Capabilities
}

func (m minimalChannel) Code() string                        { return m.code }
func (m minimalChannel) Name() string                        { return "minimal" }
func (m minimalChannel) Capabilities() channel.Capabilities  { return m.caps }
func (m minimalChannel) ConfigFields() []channel.ConfigField { return nil }
func (m minimalChannel) VerifyCallback(channel.CallbackRequest) (channel.CallbackResult, error) {
	return channel.CallbackResult{}, nil
}

func wantCode(t *testing.T, err error, code channel.ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s, got nil", code)
	}
	var ce *channel.Error
	if !errors.As(err, &ce) {
		t.Fatalf("expected *channel.Error, got %T: %v", err, err)
	}
	if ce.Code != code {
		t.Fatalf("got code %s, want %s (%v)", ce.Code, code, err)
	}
}

func TestCodePattern(t *testing.T) {
	valid := []string{"ab", "alipay_static", "a1", "x-y_z", "a" + string(make([]byte, 0))}
	_ = valid
	for _, code := range []string{"ab", "alipay_static", "a1", "x-y_z", "a" + repeat("z", 63)} {
		if !channel.Validity(code) {
			t.Fatalf("code %q should be valid", code)
		}
	}
	for _, code := range []string{"", "a", "A_1", "1abc", "-abc", "_abc", "a b", "a.b", "a/b", "a" + repeat("z", 64)} {
		if channel.Validity(code) {
			t.Fatalf("code %q should be invalid", code)
		}
	}
}

func repeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

func TestRegistryRegisterAndLookup(t *testing.T) {
	reg := channel.NewRegistry()
	static := staticChannel{}
	err := reg.Register(channel.Adapter{Channel: static, Reconciler: static})
	if err != nil {
		t.Fatalf("register static: %v", err)
	}
	gw := gatewayChannel{}
	err = reg.Register(channel.Adapter{
		Channel: gw,
		Gateway: gw,
		Acker: func(channel.CallbackResult) channel.NotificationAck {
			return channel.NotificationAck{ContentType: "text/plain", Body: []byte("success")}
		},
	})
	if err != nil {
		t.Fatalf("register gateway: %v", err)
	}
	if reg.Len() != 2 {
		t.Fatalf("Len = %d", reg.Len())
	}
	codes := reg.Codes()
	if len(codes) != 2 || codes[0] != "alipay_static" || codes[1] != "alipay_dynamic" {
		t.Fatalf("Codes = %v", codes)
	}
	entry, ok := reg.Get("alipay_static")
	if !ok || !entry.Capabilities.Reconcile {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	if _, ok := entry.Adapter.Reconciler.(staticChannel); !ok {
		t.Fatal("reconciler type mismatch")
	}
	if _, err := reg.Require("missing"); err == nil {
		t.Fatal("Require missing succeeded")
	} else {
		wantCode(t, err, channel.CodeNotFound)
	}
	// Duplicate code rejected.
	wantCode(t, reg.Register(channel.Adapter{Channel: static, Reconciler: static}), channel.CodeDuplicateCode)
	// Invalid codes rejected.
	for _, bad := range []string{"", "A", "1abc", "a.b"} {
		m := minimalChannel{code: bad, caps: channel.Capabilities{Reconcile: true}}
		wantCode(t, reg.Register(channel.Adapter{Channel: m, Reconciler: static}), channel.CodeInvalidCode)
	}
	// Empty capabilities rejected.
	m := minimalChannel{code: "empty_caps", caps: channel.Capabilities{}}
	wantCode(t, reg.Register(channel.Adapter{Channel: m, Reconciler: static}), channel.CodeEmptyCapabilities)
	// Capability detail on unsupported operation rejected.
	m = minimalChannel{code: "bad_detail", caps: channel.Capabilities{Query: true, Details: map[string]string{"refund": "nope"}}}
	wantCode(t, reg.Register(channel.Adapter{Channel: m, Reconciler: static}), channel.CodeInvalidCapability)
	// Unknown detail key rejected.
	m = minimalChannel{code: "bad_key", caps: channel.Capabilities{Query: true, Details: map[string]string{"whatever": "x"}}}
	wantCode(t, reg.Register(channel.Adapter{Channel: m, Reconciler: static}), channel.CodeInvalidCapability)
	// No gateway and no reconciler rejected.
	m = minimalChannel{code: "no_shape", caps: channel.Capabilities{Query: true}}
	wantCode(t, reg.Register(channel.Adapter{Channel: m}), channel.CodeInvalidCapability)
	// create capability without gateway rejected.
	mCreate := minimalChannel{code: "create_no_gw", caps: channel.Capabilities{Create: true}}
	wantCode(t, reg.Register(channel.Adapter{Channel: mCreate, Reconciler: static}), channel.CodeInvalidCapability)
	// notify capability on a gateway without acker rejected.
	m2 := minimalChannel{code: "gw_no_ack", caps: channel.Capabilities{Create: true, Notify: true}}
	wantCode(t, reg.Register(channel.Adapter{Channel: m2, Gateway: gw}), channel.CodeInvalidCapability)
	// Nil channel rejected.
	wantCode(t, reg.Register(channel.Adapter{}), channel.CodeInvalidCode)
}

func TestZeroValueRegistryRegister(t *testing.T) {
	var reg channel.Registry
	if reg.Len() != 0 {
		t.Fatalf("zero registry Len = %d", reg.Len())
	}
	if _, ok := reg.Get("alipay_static"); ok {
		t.Fatal("zero registry returned entry")
	}
	static := staticChannel{}
	if err := reg.Register(channel.Adapter{Channel: static, Reconciler: static}); err != nil {
		t.Fatalf("Register on zero registry: %v", err)
	}
	if reg.Len() != 1 {
		t.Fatalf("Len after Register = %d", reg.Len())
	}
	if entry, ok := reg.Get("alipay_static"); !ok || entry.Code != "alipay_static" {
		t.Fatalf("Get after Register = %+v, %v", entry, ok)
	}
	if codes := reg.Codes(); len(codes) != 1 || codes[0] != "alipay_static" {
		t.Fatalf("Codes = %v", codes)
	}
	wantCode(t, reg.Register(channel.Adapter{Channel: static, Reconciler: static}), channel.CodeDuplicateCode)
}

func TestConfigFieldsAndCapabilitiesValidation(t *testing.T) {
	if err := channel.ValidateConfigFields([]channel.ConfigField{
		{Key: "a", Label: "A", Type: channel.FieldText, Required: true},
		{Key: "b", Label: "B", Type: channel.FieldSecret, Secret: true},
		{Key: "c", Label: "C", Type: channel.FieldURL},
		{Key: "d", Label: "D", Type: channel.FieldInt},
		{Key: "e", Label: "E", Type: channel.FieldBool},
	}); err != nil {
		t.Fatalf("valid config fields rejected: %v", err)
	}
	for _, fields := range [][]channel.ConfigField{
		{{Key: "", Label: "A", Type: channel.FieldText}},
		{{Key: "a", Label: "", Type: channel.FieldText}},
		{{Key: "a", Label: "A", Type: channel.FieldText}, {Key: "a", Label: "A2", Type: channel.FieldText}},
		{{Key: "a", Label: "A", Type: "bogus"}},
	} {
		wantCode(t, channel.ValidateConfigFields(fields), channel.CodeInvalidConfig)
	}
	caps := channel.Capabilities{Create: true, Details: map[string]string{"create": "trade.precreate"}}
	if err := caps.Validate(); err != nil {
		t.Fatalf("valid caps rejected: %v", err)
	}
	if !(channel.Capabilities{}).Empty() {
		t.Fatal("Empty() = false for zero caps")
	}
	// Detail for a supported=false operation must be empty; empty string allowed
	// while non-empty text is rejected.
	if err := (channel.Capabilities{Query: true, Details: map[string]string{"refund": ""}}).Validate(); err != nil {
		t.Fatalf("empty detail for unsupported op rejected: %v", err)
	}
	wantCode(t, (channel.Capabilities{Query: true, Details: map[string]string{"refund": "nope"}}).Validate(), channel.CodeInvalidCapability)
}

func TestAdapterInterfacesAndShapes(t *testing.T) {
	static := staticChannel{}
	var _ channel.StaticQRReconciler = static
	result, err := static.Reconcile(channel.ReconcileRequest{StartUnix: 1, EndUnix: 2, PageNo: 1, PageSize: 10})
	if err != nil || len(result.Entries) != 1 || result.Entries[0].AmountCents != 1003 {
		t.Fatalf("reconcile result: %+v, %v", result, err)
	}
	page, err := static.QueryLedgerPage(channel.LedgerQuery{BillDate: "2026-12-29", PageNo: 1, PageSize: 50})
	if err != nil || len(page.Page.Entries) != 1 {
		t.Fatalf("ledger page: %+v, %v", page, err)
	}

	gw := gatewayChannel{}
	var _ channel.MerchantTradeGateway = gatewayChannel{}
	created, err := gw.CreatePayment(channel.CreatePaymentRequest{MerchantOrderNo: "SHOP-1", AmountCents: 1000})
	if err != nil || created.ChannelTradeNo != "T1" {
		t.Fatalf("create: %+v, %v", created, err)
	}
	queried, err := gw.QueryPayment(channel.QueryPaymentRequest{MerchantOrderNo: "SHOP-1"})
	if err != nil || queried.Status != channel.StatusConfirmed || queried.PaidCents != 1000 {
		t.Fatalf("query: %+v, %v", queried, err)
	}
	closed, err := gw.ClosePayment(channel.ClosePaymentRequest{MerchantOrderNo: "SHOP-1"})
	if err != nil || !closed.Closed {
		t.Fatalf("close: %+v, %v", closed, err)
	}
	cb, err := gw.VerifyCallback(channel.CallbackRequest{Method: "POST", Query: "a=1", Body: []byte("{}")})
	if err != nil || !cb.Verified || cb.MerchantOrderNo != "SHOP-1" || cb.PaidCents != 1000 {
		t.Fatalf("callback: %+v, %v", cb, err)
	}
}
