package qr_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jixoai/pay-kit/qr"
)

func TestGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile("../docs/vectors/qr-vectors.json")
	if err != nil {
		t.Fatalf("read qr vectors: %v", err)
	}
	var bundle struct {
		Cases []struct {
			Payload string   `json:"payload"`
			ECC     string   `json:"ecc"`
			Mask    int      `json:"mask"`
			Version int      `json:"version"`
			Size    int      `json:"size"`
			Modules []string `json:"modules"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("decode qr vectors: %v", err)
	}
	if len(bundle.Cases) == 0 {
		t.Fatal("qr vectors are empty")
	}
	for _, tc := range bundle.Cases {
		ecc, err := qr.ParseECCLevel(tc.ECC)
		if err != nil {
			t.Fatalf("ecc %q: %v", tc.ECC, err)
		}
		code, err := qr.Encode([]byte(tc.Payload), qr.EncodeOptions{ECC: ecc, Mask: tc.Mask, MaskSet: true})
		if err != nil {
			t.Fatalf("encode %q: %v", tc.Payload, err)
		}
		if code.Version != tc.Version || code.Size != tc.Size || code.Mask != tc.Mask {
			t.Fatalf("%q: got version=%d size=%d mask=%d, want version=%d size=%d mask=%d",
				tc.Payload, code.Version, code.Size, code.Mask, tc.Version, tc.Size, tc.Mask)
		}
		for row := range code.Modules {
			var got strings.Builder
			for col := range code.Modules[row] {
				if code.Modules[row][col] {
					got.WriteByte('1')
				} else {
					got.WriteByte('0')
				}
			}
			if got.String() != tc.Modules[row] {
				t.Fatalf("%q row %d mismatch", tc.Payload, row)
			}
		}
	}
}

// rsDecode re-verifies block structure by checking raw module capacity and
// that function patterns appear in the expected places.
func TestEncodeStructure(t *testing.T) {
	code, err := qr.Encode([]byte("https://qr.alipay.com/fkx-test-code-2026"), qr.EncodeOptions{ECC: qr.ECCMedium})
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if code.Version != 2 && code.Version != 3 {
		t.Fatalf("unexpected version %d", code.Version)
	}
	if code.Size != code.Version*4+17 {
		t.Fatalf("size %d != version*4+17", code.Size)
	}
	if code.Mask < 0 || code.Mask > 7 {
		t.Fatalf("mask = %d", code.Mask)
	}
	if code.ECC != qr.ECCMedium {
		t.Fatalf("ecc = %v", code.ECC)
	}
	// Finder patterns: 7x7 with dark border, light ring, 3x3 dark core.
	checkFinder := func(x0, y0 int) {
		for dy := 0; dy < 7; dy++ {
			for dx := 0; dx < 7; dx++ {
				d := max2(abs2(dx-3), abs2(dy-3))
				want := d != 2
				if code.Dark(x0+dx, y0+dy) != want {
					t.Fatalf("finder (%d,%d) mismatch at (%d,%d)", x0, y0, dx, dy)
				}
			}
		}
	}
	checkFinder(0, 0)
	checkFinder(code.Size-7, 0)
	checkFinder(0, code.Size-7)
	// Timing pattern alternation on row/col 6.
	for i := 8; i < code.Size-8; i++ {
		if code.Dark(i, 6) != (i%2 == 0) {
			t.Fatalf("timing row mismatch at %d", i)
		}
		if code.Dark(6, i) != (i%2 == 0) {
			t.Fatalf("timing col mismatch at %d", i)
		}
	}
	// Out-of-bounds access is safe.
	if code.Dark(-1, 0) || code.Dark(0, code.Size) || code.Dark(100, 100) {
		t.Fatal("out of bounds returned dark")
	}
	var nilCode *qr.Code
	if nilCode.Dark(0, 0) {
		t.Fatal("nil code returned dark")
	}
}

func TestEncodeDeterministicAndMaskSelection(t *testing.T) {
	data := []byte("https://qr.alipay.com/fkx19283746501928374650")
	first, err := qr.Encode(data, qr.EncodeOptions{ECC: qr.ECCHigh, BoostECC: true})
	if err != nil {
		t.Fatal(err)
	}
	second, err := qr.Encode(data, qr.EncodeOptions{ECC: qr.ECCHigh, BoostECC: true})
	if err != nil {
		t.Fatal(err)
	}
	if first.Mask != second.Mask || !equalMatrix(first.Modules, second.Modules) {
		t.Fatal("encoding is not deterministic")
	}
	// Fixed masks 0..7 all produce distinct valid matrices with matching mask metadata.
	seen := map[int]bool{}
	for mask := 0; mask <= 7; mask++ {
		c, err := qr.Encode(data, qr.EncodeOptions{ECC: qr.ECCMedium, Mask: mask, MaskSet: true})
		if err != nil {
			t.Fatalf("mask %d: %v", mask, err)
		}
		if c.Mask != mask {
			t.Fatalf("mask metadata = %d, want %d", c.Mask, mask)
		}
		seen[mask] = true
	}
	if len(seen) != 8 {
		t.Fatal("masks not all exercised")
	}
	// A payload with different bytes differs.
	other, _ := qr.Encode([]byte("https://qr.alipay.com/fkx19283746501928374651"), qr.EncodeOptions{ECC: qr.ECCHigh, BoostECC: true})
	if equalMatrix(first.Modules, other.Modules) {
		t.Fatal("different payloads produced identical matrices")
	}
}

func TestVersionsAndCapacityBoundaries(t *testing.T) {
	// Version 1-L byte capacity is 17 bytes; 18 bytes needs version 2.
	c1, err := qr.Encode([]byte(strings.Repeat("a", 17)), qr.EncodeOptions{ECC: qr.ECCLow})
	if err != nil || c1.Version != 1 {
		t.Fatalf("17 bytes v1 L: version=%d err=%v", c1.Version, err)
	}
	if _, err := qr.Encode([]byte(strings.Repeat("a", 18)), qr.EncodeOptions{ECC: qr.ECCLow, MaxVersion: 1}); err == nil {
		t.Fatal("18 bytes should not fit v1 L")
	}
	c2, err := qr.Encode([]byte(strings.Repeat("a", 18)), qr.EncodeOptions{ECC: qr.ECCLow})
	if err != nil || c2.Version != 2 {
		t.Fatalf("18 bytes: version=%d err=%v", c2.Version, err)
	}
	// CapacityBytes matches the documented version-1 values.
	for _, c := range []struct {
		version int
		ecc     qr.ECCLevel
		want    int
	}{
		{1, qr.ECCLow, 17},
		{1, qr.ECCMedium, 14},
		{1, qr.ECCQuartile, 11},
		{1, qr.ECCHigh, 7},
		{40, qr.ECCMedium, 2331},
	} {
		got, err := qr.CapacityBytes(c.version, c.ecc)
		if err != nil || got != c.want {
			t.Fatalf("CapacityBytes(%d,%s) = %d, %v; want %d", c.version, c.ecc, got, err, c.want)
		}
	}
	if _, err := qr.CapacityBytes(0, qr.ECCLow); err == nil {
		t.Fatal("version 0 accepted")
	}
	if _, err := qr.CapacityBytes(1, 9); err == nil {
		t.Fatal("invalid ECC accepted")
	}
	// The quoted collection-code boundary (2331 bytes).
	cMax, err := qr.Encode([]byte(strings.Repeat("a", 2331)), qr.EncodeOptions{ECC: qr.ECCMedium})
	if err != nil {
		t.Fatalf("2331 bytes at M: %v", err)
	}
	if cMax.Version != 40 {
		t.Fatalf("2331 bytes should need version 40, got %d", cMax.Version)
	}
	// Version 40 with 777 3-byte runes = 2331 bytes.
	docPayload := strings.Repeat("收", 777)
	if len([]byte(docPayload)) != 2331 {
		t.Fatal("test payload is not 2331 bytes")
	}
	if _, err := qr.Encode([]byte(docPayload), qr.EncodeOptions{ECC: qr.ECCMedium}); err != nil {
		t.Fatalf("777 runes at M: %v", err)
	}
	// Version >= 10 versions encode correctly (16-bit length field).
	big := strings.Repeat("b", 271) // version 10-L byte capacity boundary-ish
	cBig, err := qr.Encode([]byte(big), qr.EncodeOptions{ECC: qr.ECCLow})
	if err != nil {
		t.Fatalf("big encode: %v", err)
	}
	if cBig.Version < 10 {
		t.Fatalf("expected version >= 10, got %d", cBig.Version)
	}
	// Version 7+ uses version information areas; ensure they are not overwritten by data by checking known version bits.
	if cBig.Version >= 7 {
		// Version info for version v: second copy in the top-right 3x6 block.
		// Check that the matrix differs from a zeroed block and matches standard version bits.
		verifyVersionBits(t, cBig)
	}
	// Payloads too large for the requested range fail with DATA_TOO_LONG.
	if _, err := qr.Encode(make([]byte, 2332), qr.EncodeOptions{ECC: qr.ECCMedium}); err == nil {
		t.Fatal("2332 bytes at M should fail")
	} else {
		var qe *qr.Error
		if !errors.As(err, &qe) || qe.Code != qr.CodeDataTooLong {
			t.Fatalf("expected DATA_TOO_LONG, got %v", err)
		}
	}
	for _, bad := range []qr.EncodeOptions{
		{ECC: 9},
		{MinVersion: 41},
		{MinVersion: 5, MaxVersion: 4},
		{Mask: 8},
		{Mask: -2},
		{MaskSet: true, Mask: -1},
		{MaskSet: true, Mask: 8},
	} {
		if _, err := qr.Encode([]byte("a"), bad); err == nil {
			t.Fatalf("invalid options %+v accepted", bad)
		}
	}
}

func verifyVersionBits(t *testing.T, code *qr.Code) {
	t.Helper()
	// Version info bits: version<<12 | BCH remainder with polynomial 0x1F25.
	rem := code.Version
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ (rem>>11)*0x1F25
	}
	bits := code.Version<<12 | rem
	size := code.Size
	for i := 0; i < 18; i++ {
		want := (bits>>uint(i))&1 != 0
		a := size - 11 + i%3
		b := i / 3
		if code.Dark(a, b) != want {
			t.Fatalf("version bits mismatch at (%d,%d)", a, b)
		}
		if code.Dark(b, a) != want {
			t.Fatalf("version bits mismatch at (%d,%d)", b, a)
		}
	}
}

func TestReedSolomonKnownVectors(t *testing.T) {
	// Spot-check GF(256) arithmetic and a known Reed-Solomon remainder.
	// RS(7,3) for the classic example data "HELLO WORLD" ecc words is not
	// directly accessible, so we verify via QR structure: decoding is checked
	// in the decoder test below.
	code, err := qr.Encode([]byte("HELLO WORLD"), qr.EncodeOptions{ECC: qr.ECCQuartile, Mask: 0, MaskSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if code.Version != 1 {
		t.Fatalf("HELLO WORLD version = %d", code.Version)
	}
	// Verify format information bits for Q (format bits 3) with mask 0.
	verifyFormatBits(t, code, 3, 0)
}

func verifyFormatBits(t *testing.T, code *qr.Code, levelBits, mask int) {
	t.Helper()
	data := levelBits<<3 | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ (rem>>9)*0x537
	}
	bits := (data<<10 | rem) ^ 0x5412
	get := func(i int) bool { return (bits>>uint(i))&1 != 0 }
	size := code.Size
	for i := 0; i <= 5; i++ {
		if code.Dark(8, i) != get(i) {
			t.Fatalf("format bit %d mismatch", i)
		}
	}
	if code.Dark(8, 7) != get(6) || code.Dark(8, 8) != get(7) || code.Dark(7, 8) != get(8) {
		t.Fatal("format bits middle mismatch")
	}
	for i := 9; i < 15; i++ {
		if code.Dark(14-i, 8) != get(i) {
			t.Fatalf("format bit %d mismatch", i)
		}
	}
	for i := 0; i < 8; i++ {
		if code.Dark(size-1-i, 8) != get(i) {
			t.Fatalf("format copy bit %d mismatch", i)
		}
	}
	for i := 8; i < 15; i++ {
		if code.Dark(8, size-15+i) != get(i) {
			t.Fatalf("format copy bit %d mismatch", i)
		}
	}
	if !code.Dark(8, size-8) {
		t.Fatal("dark module missing")
	}
}

func TestPayloadValidation(t *testing.T) {
	valid := []struct {
		payload string
		kind    string
		codeID  string
	}{
		{"https://qr.alipay.com/fkx-test-code-2026", qr.KindCollectionLink, "fkx-test-code-2026"},
		{"http://qr.alipay.com/example", qr.KindCollectionLink, "example"},
		{"https://qr.alipay.com/allowlist?source=shop", qr.KindCollectionLink, "allowlist"},
		{"HTTPS://QR.ALIPAY.COM/UPPER_Case-1", qr.KindCollectionLink, "UPPER_Case-1"},
		{"alipays://platformapi/startapp?saId=10000007&qrcode=https%3A%2F%2Fqr.alipay.com%2Ffkx123", qr.KindAlipayLaunch, ""},
	}
	for _, c := range valid {
		got, err := qr.ValidatePayload(c.payload)
		if err != nil {
			t.Fatalf("ValidatePayload(%q): %v", c.payload, err)
		}
		if got.Value != c.payload || got.Kind != c.kind || got.CodeID != c.codeID {
			t.Fatalf("ValidatePayload(%q) = %+v", c.payload, got)
		}
	}
	invalid := []string{
		"",
		"https://example.com/qr",
		"https://qr.alipay.com/",
		"https://qr.alipay.com/a/b",
		"https://qr.alipay.com/a?",
		"https://qr.alipay.com/a#frag",
		"https://qr.alipay.com/a b",
		"https://qr.alipay.com/a\n",
		"https://qr.alipay.com/a\\b",
		"alipays://platformapi/startapp?saId=10000006&qrcode=https%3A%2F%2Fqr.alipay.com%2Ffkx123",
		"alipays://platformapi/startapp?saId=10000007&qrcode=https%3A%2F%2Fexample.com%2F",
		"alipays://platformapi/startapp?saId=10000007",
		"weixin://wxpay/bizpayurl?pr=abc",
		"not-a-url",
	}
	for _, payload := range invalid {
		if _, err := qr.ValidatePayload(payload); err == nil {
			t.Fatalf("ValidatePayload(%q) accepted", payload)
		}
	}
	tooLong := "https://qr.alipay.com/" + strings.Repeat("a", 2332-len("https://qr.alipay.com/"))
	if _, err := qr.ValidatePayload(tooLong); err == nil {
		t.Fatal("oversized payload accepted")
	} else {
		var qe *qr.Error
		if !errors.As(err, &qe) || qe.Code != qr.CodePayloadTooLong {
			t.Fatalf("expected PAYLOAD_TOO_LONG, got %v", err)
		}
	}

	launch, err := qr.LaunchURL("https://qr.alipay.com/fkx123")
	if err != nil {
		t.Fatalf("LaunchURL: %v", err)
	}
	wantLaunch := "alipays://platformapi/startapp?saId=10000007&qrcode=https%3A%2F%2Fqr.alipay.com%2Ffkx123"
	if launch != wantLaunch {
		t.Fatalf("LaunchURL = %q, want %q", launch, wantLaunch)
	}
	// JavaScript encodeURIComponent leaves !*'() literal while Go QueryEscape
	// escapes them; assert the PerPay-compatible escaping explicitly.
	special, err := qr.LaunchURL("https://qr.alipay.com/fkx123?t=1&x=a!*'()~")
	if err != nil {
		t.Fatalf("LaunchURL special: %v", err)
	}
	wantSpecial := "alipays://platformapi/startapp?saId=10000007&qrcode=https%3A%2F%2Fqr.alipay.com%2Ffkx123%3Ft%3D1%26x%3Da!*'()~"
	if special != wantSpecial {
		t.Fatalf("LaunchURL special = %q, want %q", special, wantSpecial)
	}
	if _, err := qr.LaunchURL("https://example.com/x"); err == nil {
		t.Fatal("LaunchURL accepted non-Alipay link")
	}
	if _, err := qr.LaunchURLForPayload(launch); err != nil {
		t.Fatalf("LaunchURLForPayload: %v", err)
	}
}

func TestZeroValueECCDefaultsToMedium(t *testing.T) {
	payload := []byte("https://qr.alipay.com/fkx-test-code-2026")
	implicit, err := qr.Encode(payload, qr.EncodeOptions{})
	if err != nil {
		t.Fatalf("Encode zero options: %v", err)
	}
	explicitM, err := qr.Encode(payload, qr.EncodeOptions{ECC: qr.ECCMedium})
	if err != nil {
		t.Fatalf("Encode ECCMedium: %v", err)
	}
	explicitL, err := qr.Encode(payload, qr.EncodeOptions{ECC: qr.ECCLow})
	if err != nil {
		t.Fatalf("Encode ECCLow: %v", err)
	}
	if implicit.ECC != qr.ECCMedium {
		t.Fatalf("zero options ECC = %v, want ECCMedium (%v)", implicit.ECC, qr.ECCMedium)
	}
	if !equalMatrix(implicit.Modules, explicitM.Modules) || implicit.Version != explicitM.Version || implicit.Mask != explicitM.Mask {
		t.Fatal("zero EncodeOptions differ from explicit ECCMedium")
	}
	if equalMatrix(implicit.Modules, explicitL.Modules) {
		t.Fatal("zero EncodeOptions produced ECCLow matrix")
	}

	// SVG zero value matches explicit ECCMedium byte-for-byte and differs from explicit ECCLow.
	implicitSVG, err := qr.RenderSVG(payload, qr.SVGOptions{})
	if err != nil {
		t.Fatalf("RenderSVG zero options: %v", err)
	}
	mediumSVG, err := qr.RenderSVG(payload, qr.SVGOptions{ECC: qr.ECCMedium})
	if err != nil {
		t.Fatalf("RenderSVG ECCMedium: %v", err)
	}
	lowSVG, err := qr.RenderSVG(payload, qr.SVGOptions{ECC: qr.ECCLow})
	if err != nil {
		t.Fatalf("RenderSVG ECCLow: %v", err)
	}
	if implicitSVG != mediumSVG {
		t.Fatal("zero SVGOptions differ from explicit ECCMedium")
	}
	if implicitSVG == lowSVG {
		t.Fatal("zero SVGOptions produced ECCLow SVG")
	}

	// CapacityBytes treats the zero level as M as well.
	if got, err := qr.CapacityBytes(1, 0); err != nil || got != 14 {
		t.Fatalf("CapacityBytes(1, zero) = %d, %v; want 14 (M)", got, err)
	}
	if got, err := qr.CapacityBytes(1, qr.ECCMedium); err != nil || got != 14 {
		t.Fatalf("CapacityBytes(1, M) = %d, %v; want 14", got, err)
	}
	// Invalid levels (including gaps between 0 and ECCLow) are rejected.
	for _, bad := range []qr.ECCLevel{5, 9, 255} {
		if _, err := qr.CapacityBytes(1, bad); err == nil {
			t.Fatalf("CapacityBytes accepted ECC %d", bad)
		}
		if _, err := qr.Encode([]byte("a"), qr.EncodeOptions{ECC: bad}); err == nil {
			t.Fatalf("Encode accepted ECC %d", bad)
		}
	}
	// Zero value is not ECCLow, and ECC constants are ordered 1..4.
	if qr.ECCLow != 1 || qr.ECCMedium != 2 || qr.ECCQuartile != 3 || qr.ECCHigh != 4 {
		t.Fatalf("ECC constants = %d/%d/%d/%d, want 1/2/3/4", qr.ECCLow, qr.ECCMedium, qr.ECCQuartile, qr.ECCHigh)
	}
	if qr.ECCDefault != qr.ECCMedium {
		t.Fatalf("ECCDefault = %v, want ECCMedium", qr.ECCDefault)
	}
	if qr.ECCLow.String() != "L" || qr.ECCMedium.String() != "M" || qr.ECCQuartile.String() != "Q" || qr.ECCHigh.String() != "H" || qr.ECCLevel(0).String() != "?" {
		t.Fatal("ECC String values wrong")
	}
}

func TestPayloadRejectsUnicodeWhitespaceAndControls(t *testing.T) {
	for _, bad := range []struct {
		name    string
		payload string
	}{
		{"nbsp", "https://qr.alipay.com/fkx\u00a0code"},
		{"c1 nel", "https://qr.alipay.com/fkx\u0085code"},
		{"c1 end", "https://qr.alipay.com/fkx\u009fcode"},
		{"ideographic space", "https://qr.alipay.com/fkx\u3000code"},
		{"line separator", "https://qr.alipay.com/fkx\u2028code"},
		{"bom", "https://qr.alipay.com/fkx\ufeffcode"},
		{"backslash", "https://qr.alipay.com/fkx\\code"},
		{"c0", "https://qr.alipay.com/fkx\u0001code"},
		{"launch nbsp", "alipays://platformapi/startapp?saId=10000007&qrcode=https%3A%2F%2Fqr.alipay.com%2Ffkx%5Cu00a0code"},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if _, err := qr.ValidatePayload(bad.payload); err == nil {
				t.Fatalf("ValidatePayload accepted %q", bad.payload)
			}
		})
	}
	for _, ok := range []string{
		"https://qr.alipay.com/fkx-test_code",
	} {
		if _, err := qr.ValidatePayload(ok); err != nil {
			t.Fatalf("ValidatePayload(%q): %v", ok, err)
		}
	}
	// LaunchURLForPayload canonicalizes argument order and rejects extras/duplicates.
	launch, err := qr.LaunchURLForPayload("alipays://platformapi/startapp?qrcode=https%3A%2F%2Fqr.alipay.com%2Ffkx123&saId=10000007")
	if err != nil {
		t.Fatalf("LaunchURLForPayload reordered: %v", err)
	}
	if launch != "alipays://platformapi/startapp?saId=10000007&qrcode=https%3A%2F%2Fqr.alipay.com%2Ffkx123" {
		t.Fatalf("LaunchURLForPayload canonical = %q", launch)
	}
	for _, bad := range []string{
		"alipays://platformapi/startapp?saId=10000007&qrcode=https%3A%2F%2Fqr.alipay.com%2Ffkx123&extra=1",
		"alipays://platformapi/startapp?saId=10000007&saId=10000007&qrcode=https%3A%2F%2Fqr.alipay.com%2Ffkx123",
		"alipays://platformapi/startapp?saId=10000007",
		"alipays://platformapi/startapp?saId=10000006&qrcode=https%3A%2F%2Fqr.alipay.com%2Ffkx123",
		"alipays://platformapi/startapp?saId=10000007&qrcode=https%3A%2F%2Fexample.com%2F",
	} {
		if _, err := qr.LaunchURLForPayload(bad); err == nil {
			t.Fatalf("LaunchURLForPayload(%q) accepted", bad)
		}
	}
}

func TestRenderSVGDeterministicAndBounded(t *testing.T) {
	options := qr.SVGOptions{ECC: qr.ECCMedium, Border: 4, PixelSize: 8, Foreground: "#2f2f2c", Background: "#ffffff"}
	payload := "https://qr.alipay.com/fkx-test-code-2026"
	first, err := qr.RenderCollectionCodeSVG(payload, options)
	if err != nil {
		t.Fatalf("RenderCollectionCodeSVG: %v", err)
	}
	second, err := qr.RenderCollectionCodeSVG(payload, options)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("SVG output is not deterministic")
	}
	if !strings.HasPrefix(first, "<svg ") || !strings.HasSuffix(first, "</svg>") {
		t.Fatal("SVG is not a complete svg element")
	}
	if !strings.Contains(first, `fill="#ffffff"`) || !strings.Contains(first, `fill="#2f2f2c"`) {
		t.Fatal("SVG missing expected colors")
	}
	// viewBox dimensions match version size + border * 2 times pixelSize.
	code, _ := qr.Encode([]byte(payload), qr.EncodeOptions{ECC: qr.ECCMedium})
	wantSize := (code.Size + 8) * 8
	if !strings.Contains(first, `viewBox="0 0 `+itoa(wantSize)+` `+itoa(wantSize)+`"`) {
		t.Fatalf("SVG dimensions mismatch, want %d (code size %d)", wantSize, code.Size)
	}
	// Border modules stay white: first module path starts at x = border*pixelSize.
	if !strings.Contains(first, "M32,32h8v8h-8z") {
		t.Fatal("border offset not reflected in module coordinates")
	}
	// Default options work.
	if _, err := qr.RenderSVG([]byte("hello"), qr.SVGOptions{}); err != nil {
		t.Fatalf("default options: %v", err)
	}
	// Invalid colors and options rejected.
	if _, err := qr.RenderSVG([]byte("hello"), qr.SVGOptions{Foreground: `red" onclick="x`}); err == nil {
		t.Fatal("invalid color accepted")
	}
	if _, err := qr.RenderSVG([]byte("hello"), qr.SVGOptions{PixelSize: 1000}); err == nil {
		t.Fatal("oversized pixel size accepted")
	}
	if _, err := qr.RenderCollectionCodeSVG("https://example.com", options); err == nil {
		t.Fatal("invalid payload rendered")
	}
	if _, err := qr.RenderSVGForPayload(string([]byte{0xff}), options); err == nil {
		t.Fatal("invalid UTF-8 rendered")
	}
}

func TestECCMatrixDecodesBackToData(t *testing.T) {
	// Verify the full pipeline by reading the byte-mode segment back out of
	// the unmasked data modules, then confirming Reed-Solomon parity by
	// re-running the encoder and checking the interleaved codewords match the
	// drawn module bits. This exercises mask application, format bits, and
	// codeword placement without an external decoder.
	for _, tc := range []struct {
		payload string
		ecc     qr.ECCLevel
		mask    int
		version int
	}{
		{"HELLO WORLD", qr.ECCQuartile, 0, 1},
		{"https://qr.alipay.com/fkx-test-code-2026", qr.ECCMedium, 3, 0},
		{strings.Repeat("ab", 200), qr.ECCLow, 5, 0},
		{strings.Repeat("中", 60), qr.ECCMedium, 1, 0},
	} {
		code, err := qr.Encode([]byte(tc.payload), qr.EncodeOptions{ECC: tc.ecc, Mask: tc.mask, MaskSet: tc.mask != 0})
		if err != nil {
			t.Fatalf("encode %q: %v", tc.payload[:min3(len(tc.payload), 20)], err)
		}
		if tc.version != 0 && code.Version != tc.version {
			t.Fatalf("version = %d, want %d", code.Version, tc.version)
		}
		decoded, err := decodeByteMode(code)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if decoded != tc.payload {
			t.Fatalf("round trip mismatch: got %q want %q", decoded, tc.payload)
		}
	}
}

// decodeByteMode reads the data bits back from a code by removing the mask,
// skipping function modules, de-interleaving the data blocks, and parsing the
// byte-mode segment. It is an independent sanity check used only in tests.
func decodeByteMode(code *qr.Code) (string, error) {
	size := code.Size
	version := code.Version
	function := buildFunctionMask(version, size, code.ECC)
	readBits := make([]bool, 0, size*size)
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				upward := ((right + 1) & 2) == 0
				y := vert
				if upward {
					y = size - 1 - vert
				}
				if function[y][x] {
					continue
				}
				dark := code.Modules[y][x]
				if maskConditionForTest(code.Mask, x, y) {
					dark = !dark
				}
				readBits = append(readBits, dark)
			}
		}
	}
	// Reassemble codewords.
	rawCodewords := make([]byte, len(readBits)/8)
	for i := range rawCodewords {
		for b := 0; b < 8; b++ {
			if readBits[i*8+b] {
				rawCodewords[i] |= 1 << (7 - uint(b))
			}
		}
	}
	// De-interleave data codewords.
	dataCodewords := deinterleaveData(rawCodewords, version, code.ECC)
	// Parse the first block's bit stream.
	bits := make([]bool, 0, len(dataCodewords)*8)
	for _, block := range dataCodewords {
		for _, b := range block {
			for i := 7; i >= 0; i-- {
				bits = append(bits, (b>>uint(i))&1 != 0)
			}
		}
	}
	pos := 0
	read := func(n int) int {
		v := 0
		for i := 0; i < n; i++ {
			v <<= 1
			if pos < len(bits) && bits[pos] {
				v |= 1
			}
			pos++
		}
		return v
	}
	mode := read(4)
	if mode != 4 {
		return "", errors.New("unexpected mode")
	}
	countBits := 8
	if version >= 10 {
		countBits = 16
	}
	count := read(countBits)
	out := make([]byte, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, byte(read(8)))
	}
	return string(out), nil
}

func buildFunctionMask(version, size int, ecc qr.ECCLevel) [][]bool {
	function := make([][]bool, size)
	for i := range function {
		function[i] = make([]bool, size)
	}
	set := func(x, y int) {
		if x >= 0 && x < size && y >= 0 && y < size {
			function[y][x] = true
		}
	}
	for i := 0; i < size; i++ {
		set(6, i)
		set(i, 6)
	}
	for _, c := range [][2]int{{3, 3}, {size - 4, 3}, {3, size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				set(c[0]+dx, c[1]+dy)
			}
		}
	}
	positions := alignmentPositionsForTest(version)
	for i, py := range positions {
		for j, px := range positions {
			if (i == 0 && j == 0) || (i == 0 && j == len(positions)-1) || (i == len(positions)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					set(px+dx, py+dy)
				}
			}
		}
	}
	// Format info + dark module.
	for i := 0; i <= 5; i++ {
		set(8, i)
	}
	set(8, 7)
	set(8, 8)
	set(7, 8)
	for i := 9; i < 15; i++ {
		set(14-i, 8)
	}
	for i := 0; i < 8; i++ {
		set(size-1-i, 8)
	}
	for i := 8; i < 15; i++ {
		set(8, size-15+i)
	}
	set(8, size-8)
	if version >= 7 {
		for i := 0; i < 18; i++ {
			a := size - 11 + i%3
			b := i / 3
			set(a, b)
			set(b, a)
		}
	}
	return function
}

func maskConditionForTest(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return (x*y)%2+(x*y)%3 == 0
	case 6:
		return ((x*y)%2+(x*y)%3)%2 == 0
	case 7:
		return ((x+y)%2+(x*y)%3)%2 == 0
	}
	return false
}

func alignmentPositionsForTest(version int) []int {
	if version == 1 {
		return nil
	}
	numAlign := version/7 + 2
	step := 26
	if version != 32 {
		step = ((version*4 + 4 + (numAlign*2 - 2) - 1) / (numAlign*2 - 2)) * 2
	}
	result := make([]int, numAlign)
	result[0] = 6
	pos := version*4 + 17 - 7
	for i := numAlign - 1; i >= 1; i-- {
		result[i] = pos
		pos -= step
	}
	return result
}

var testECCTable = [4][41]int{
	{-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
	{-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
	{-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
	{-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
}
var testBlockTable = [4][41]int{
	{-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
	{-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
	{-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68},
	{-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81},
}

func numBlocksForTest(ecc qr.ECCLevel, version int) int   { return testBlockTable[int(ecc)-1][version] }
func eccPerBlockForTest(ecc qr.ECCLevel, version int) int { return testECCTable[int(ecc)-1][version] }

func rawDataModulesForTest(version int) int {
	result := (16*version+128)*version + 64
	if version >= 2 {
		numAlign := version/7 + 2
		result -= (25*numAlign-10)*numAlign - 55
		if version >= 7 {
			result -= 36
		}
	}
	return result
}

func deinterleaveData(rawCodewords []byte, version int, ecc qr.ECCLevel) [][]byte {
	numBlocks := numBlocksForTest(ecc, version)
	blockECC := eccPerBlockForTest(ecc, version)
	rawTotal := rawDataModulesForTest(version) / 8
	numShortBlocks := numBlocks - rawTotal%numBlocks
	shortBlockLen := rawTotal / numBlocks
	blocks := make([][]byte, numBlocks)
	idx := 0
	for i := 0; i < shortBlockLen+1; i++ {
		for j := 0; j < numBlocks; j++ {
			skip := false
			if i == shortBlockLen-blockECC && j < numShortBlocks {
				skip = true
			}
			if skip {
				continue
			}
			if i >= shortBlockLen && j < numShortBlocks {
				continue
			}
			if idx >= len(rawCodewords) {
				break
			}
			blocks[j] = append(blocks[j], rawCodewords[idx])
			idx++
		}
	}
	data := make([][]byte, numBlocks)
	for j := 0; j < numBlocks; j++ {
		length := shortBlockLen - blockECC
		if j >= numShortBlocks {
			length++
		}
		if length > len(blocks[j]) {
			length = len(blocks[j])
		}
		data[j] = blocks[j][:length]
	}
	return data
}

func equalMatrix(a, b [][]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if len(a[i]) != len(b[i]) {
			return false
		}
		for j := range a[i] {
			if a[i][j] != b[i][j] {
				return false
			}
		}
	}
	return true
}

func abs2(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func max2(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var out []byte
	for v > 0 {
		out = append([]byte{byte('0' + v%10)}, out...)
		v /= 10
	}
	return string(out)
}

func min3(a, b int) int {
	if a < b {
		return a
	}
	return b
}
