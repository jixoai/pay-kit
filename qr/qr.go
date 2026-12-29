// Package qr implements deterministic QR Code encoding (ISO/IEC 18004, byte
// mode, versions 1..40, error correction L/M/Q/H) and rendering to SVG, plus
// validation of Alipay collection-code payloads.
//
// The encoder uses only the standard library and produces byte-identical
// output for the same input and options. It includes a full Reed-Solomon
// error correction implementation and the eight standard mask patterns with
// penalty-based automatic mask selection.
package qr

import (
	"errors"
	"fmt"
	"strings"
)

// Bounds and defaults.
const (
	// MinVersion is the smallest QR code version.
	MinVersion = 1
	// MaxVersion is the largest QR code version.
	MaxVersion = 40
	// MaxPayloadBytes is the largest accepted QR byte payload (2331 bytes,
	// the version-40 M byte-mode capacity).
	MaxPayloadBytes = 2331
	// DefaultPixelSize is the default SVG pixel size per module.
	DefaultPixelSize = 8
	// DefaultBorder is the default quiet zone in modules.
	DefaultBorder = 4
)

// ErrorCode identifies a QR package failure.
type ErrorCode string

// Error codes.
const (
	CodeInvalidPayload ErrorCode = "INVALID_PAYLOAD"
	CodePayloadTooLong ErrorCode = "PAYLOAD_TOO_LONG"
	CodeDataTooLong    ErrorCode = "DATA_TOO_LONG"
	CodeInvalidVersion ErrorCode = "INVALID_VERSION"
	CodeInvalidECC     ErrorCode = "INVALID_ECC"
	CodeInvalidMask    ErrorCode = "INVALID_MASK"
	CodeInvalidOption  ErrorCode = "INVALID_OPTION"
	CodeInvalidColor   ErrorCode = "INVALID_COLOR"
	CodeUnsupportedURL ErrorCode = "UNSUPPORTED_URL"
)

// Error is the typed error returned by this package.
type Error struct {
	Code    ErrorCode
	Message string
}

// Error implements error.
func (e *Error) Error() string {
	return fmt.Sprintf("qr:%s: %s", e.Code, e.Message)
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

// ECCLevel is a QR error correction level.
type ECCLevel uint8

// Error correction levels, ordered from lowest to highest recovery capacity.
// Values start at 1 so that the Go zero value ECCLevel(0) is the unset
// default, which Encode, CapacityBytes and RenderSVG treat as ECCMedium (M).
const (
	// ECCLow recovers about 7% of codewords.
	ECCLow ECCLevel = 1
	// ECCMedium recovers about 15% of codewords.
	ECCMedium ECCLevel = 2
	// ECCQuartile recovers about 25% of codewords.
	ECCQuartile ECCLevel = 3
	// ECCHigh recovers about 30% of codewords.
	ECCHigh ECCLevel = 4
	// ECCDefault is the default level used for the zero value.
	ECCDefault = ECCMedium
)

// String returns "L", "M", "Q", or "H".
func (l ECCLevel) String() string {
	switch l {
	case ECCLow:
		return "L"
	case ECCMedium:
		return "M"
	case ECCQuartile:
		return "Q"
	case ECCHigh:
		return "H"
	default:
		return "?"
	}
}

// ParseECCLevel parses "L", "M", "Q", or "H" (case-insensitive).
func ParseECCLevel(value string) (ECCLevel, error) {
	switch strings.ToUpper(value) {
	case "L":
		return ECCLow, nil
	case "M":
		return ECCMedium, nil
	case "Q":
		return ECCQuartile, nil
	case "H":
		return ECCHigh, nil
	default:
		return 0, newError(CodeInvalidECC, "ECC level must be L, M, Q or H")
	}
}

// EncodeOptions configures QR encoding. The zero value encodes with ECC
// medium (ECCMedium), versions 1..40, automatic mask selection, and no ECC
// boosting.
type EncodeOptions struct {
	// ECC is the requested error correction level.
	ECC ECCLevel
	// MinVersion is the smallest allowed version (0 means 1).
	MinVersion int
	// MaxVersion is the largest allowed version (0 means 40).
	MaxVersion int
	// BoostECC raises the ECC level to the highest level that still fits the
	// chosen version.
	BoostECC bool
	// Mask selects a fixed mask pattern 0..7. Zero means automatic selection
	// (Go zero value); to force mask pattern 0, set Mask=0 and MaskSet=true.
	Mask int
	// MaskSet makes Mask explicit, including Mask=0 for the first mask pattern.
	MaskSet bool
	// AutoMask forces automatic mask selection, overriding Mask and MaskSet.
	AutoMask bool
}

// Code is an encoded QR symbol without a quiet zone.
type Code struct {
	Version int
	Size    int
	ECC     ECCLevel
	Mask    int
	// Modules is indexed [row][column]; true means a dark module.
	Modules [][]bool
}

// Dark reports whether the module at column x, row y is dark. Out-of-bounds
// coordinates return false.
func (c *Code) Dark(x, y int) bool {
	if c == nil || x < 0 || y < 0 || x >= c.Size || y >= c.Size {
		return false
	}
	return c.Modules[y][x]
}

// Table data from ISO/IEC 18004. Index 0 is padding for version 0; indices
// 1..40 correspond to QR versions.
var (
	eccCodewordsPerBlock = [4][41]int{
		{-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
		{-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
		{-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
		{-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
	}
	numErrorCorrectionBlocks = [4][41]int{
		{-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
		{-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
		{-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68},
		{-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81},
	}
	// formatBitsLevel maps our ECC level (minus one, since 0 is the unset
	// default) to the two format-information bits.
	formatBitsLevel = [4]int{1, 0, 3, 2}
)

// numRawDataModules returns the number of data modules (excluding function
// patterns) for a version, as defined by the QR standard.
func numRawDataModules(version int) int {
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

// eccIndex maps a non-zero ECC level to its zero-based table row.
func eccIndex(ecc ECCLevel) int { return int(ecc) - 1 }

// numDataCodewords returns the number of data codewords for a version and ECC
// level.
func numDataCodewords(version int, ecc ECCLevel) int {
	idx := eccIndex(ecc)
	return numRawDataModules(version)/8 - eccCodewordsPerBlock[idx][version]*numErrorCorrectionBlocks[idx][version]
}

// CapacityBytes returns the maximum byte-mode payload length for a version
// and ECC level.
func CapacityBytes(version int, ecc ECCLevel) (int, error) {
	if version < MinVersion || version > MaxVersion {
		return 0, newError(CodeInvalidVersion, "version must be between 1 and 40")
	}
	if ecc == 0 {
		ecc = ECCDefault
	}
	if ecc < ECCLow || ecc > ECCHigh {
		return 0, newError(CodeInvalidECC, "ECC level must be L, M, Q or H")
	}
	countBits := 8
	if version >= 10 {
		countBits = 16
	}
	codewords := numDataCodewords(version, ecc)
	// Total bits available for mode indicator + character count + payload.
	available := codewords*8 - 4 - countBits
	if available < 0 {
		return 0, nil
	}
	return available / 8, nil
}

// Encode encodes data in byte mode into a QR symbol.
func Encode(data []byte, options EncodeOptions) (*Code, error) {
	// Normalize options. ECCLevel(0) is the unset default and selects M.
	ecc := options.ECC
	if ecc == 0 {
		ecc = ECCDefault
	}
	if ecc < ECCLow || ecc > ECCHigh {
		return nil, newError(CodeInvalidECC, "ECC level must be L, M, Q or H")
	}
	minVersion := options.MinVersion
	if minVersion == 0 {
		minVersion = MinVersion
	}
	maxVersion := options.MaxVersion
	if maxVersion == 0 {
		maxVersion = MaxVersion
	}
	if minVersion < MinVersion || maxVersion > MaxVersion || minVersion > maxVersion {
		return nil, newError(CodeInvalidVersion, "version range must be within 1..40 and not empty")
	}
	if options.Mask != 0 && (options.Mask < -1 || options.Mask > 7) {
		return nil, newError(CodeInvalidMask, "mask must be -1 (auto) or 0..7")
	}
	fixedMask := -1
	if options.AutoMask {
		fixedMask = -1
	} else if options.MaskSet || options.Mask > 0 {
		// A positive Mask selects that pattern without MaskSet; Mask=-1 is auto
		// and Mask=0 requires MaskSet because it is indistinguishable from the
		// zero value.
		fixedMask = options.Mask
		if fixedMask < 0 || fixedMask > 7 {
			return nil, newError(CodeInvalidMask, "explicit mask must be 0..7")
		}
	}

	// Byte mode segment.
	numChars := len(data)
	modeBits := 0b0100
	var version int
	found := false
	for v := minVersion; v <= maxVersion; v++ {
		countBits := byteCountBits(v)
		if numChars >= 1<<countBits {
			continue
		}
		usedBits := 4 + countBits + 8*numChars
		if usedBits <= numDataCodewords(v, ecc)*8 {
			version = v
			found = true
			break
		}
	}
	if !found {
		return nil, newError(CodeDataTooLong, "data does not fit in the requested QR version range")
	}

	// Calculate the exact bit length used by the segment at this version.
	countBits := byteCountBits(version)
	dataUsedBits := 4 + countBits + 8*numChars
	if options.BoostECC {
		for _, candidate := range []ECCLevel{ECCMedium, ECCQuartile, ECCHigh} {
			if candidate > ecc && dataUsedBits <= numDataCodewords(version, candidate)*8 {
				ecc = candidate
			}
		}
	}

	// Build the bit stream.
	capacityBits := numDataCodewords(version, ecc) * 8
	bits := make([]bool, 0, capacityBits)
	bits = appendBits(bits, modeBits, 4)
	bits = appendBits(bits, numChars, countBits)
	for _, b := range data {
		bits = appendBits(bits, int(b), 8)
	}
	// Terminator: up to 4 zero bits.
	terminator := capacityBits - len(bits)
	if terminator > 4 {
		terminator = 4
	}
	bits = appendBits(bits, 0, terminator)
	// Pad to byte boundary.
	if rem := len(bits) % 8; rem != 0 {
		bits = appendBits(bits, 0, 8-rem)
	}
	// Pad bytes 0xEC, 0x11 alternating.
	for pad := 0xEC; len(bits) < capacityBits; pad ^= 0xEC ^ 0x11 {
		bits = appendBits(bits, pad, 8)
	}
	dataCodewords := make([]byte, len(bits)/8)
	for i, bit := range bits {
		if bit {
			dataCodewords[i/8] |= 1 << (7 - uint(i%8))
		}
	}

	matrix := newMatrix(version, ecc, dataCodewords, fixedMask)
	return matrix, nil
}

func byteCountBits(version int) int {
	if version <= 9 {
		return 8
	}
	return 16
}

func appendBits(bits []bool, value, length int) []bool {
	for i := length - 1; i >= 0; i-- {
		bits = append(bits, (value>>uint(i))&1 != 0)
	}
	return bits
}

// newMatrix builds the QR matrix and chooses a mask when fixedMask is -1.
func newMatrix(version int, ecc ECCLevel, dataCodewords []byte, fixedMask int) *Code {
	size := version*4 + 17
	modules := make([][]bool, size)
	isFunction := make([][]bool, size)
	for i := range modules {
		modules[i] = make([]bool, size)
		isFunction[i] = make([]bool, size)
	}
	setFunction := func(x, y int, dark bool) {
		modules[y][x] = dark
		isFunction[y][x] = true
	}

	// Timing patterns.
	for i := 0; i < size; i++ {
		setFunction(6, i, i%2 == 0)
		setFunction(i, 6, i%2 == 0)
	}
	// Finder patterns with separators.
	drawFinder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := cx+dx, cy+dy
				if x < 0 || x >= size || y < 0 || y >= size {
					continue
				}
				dist := max(abs(dx), abs(dy))
				setFunction(x, y, dist != 2 && dist != 4)
			}
		}
	}
	drawFinder(3, 3)
	drawFinder(size-4, 3)
	drawFinder(3, size-4)
	// Alignment patterns.
	positions := alignmentPositions(version)
	for i, py := range positions {
		for j, px := range positions {
			if (i == 0 && j == 0) || (i == 0 && j == len(positions)-1) || (i == len(positions)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					setFunction(px+dx, py+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	drawFormatBits := func(mask int) {
		data := formatBitsLevel[eccIndex(ecc)]<<3 | mask
		rem := data
		for i := 0; i < 10; i++ {
			rem = (rem << 1) ^ (rem>>9)*1335
		}
		bits := (data << 10) | rem
		bits ^= 0x5412
		getBit := func(i int) bool { return (bits>>uint(i))&1 != 0 }
		for i := 0; i <= 5; i++ {
			setFunction(8, i, getBit(i))
		}
		setFunction(8, 7, getBit(6))
		setFunction(8, 8, getBit(7))
		setFunction(7, 8, getBit(8))
		for i := 9; i < 15; i++ {
			setFunction(14-i, 8, getBit(i))
		}
		for i := 0; i < 8; i++ {
			setFunction(size-1-i, 8, getBit(i))
		}
		for i := 8; i < 15; i++ {
			setFunction(8, size-15+i, getBit(i))
		}
		setFunction(8, size-8, true)
	}
	// Reserve format information areas and the fixed dark module.
	drawFormatBits(0)
	// Version information for versions >= 7.
	if version >= 7 {
		rem := version
		for i := 0; i < 12; i++ {
			rem = (rem << 1) ^ (rem>>11)*7973
		}
		bits := version<<12 | rem
		for i := 0; i < 18; i++ {
			dark := (bits>>uint(i))&1 != 0
			a := size - 11 + i%3
			b := i / 3
			setFunction(a, b, dark)
			setFunction(b, a, dark)
		}
	}

	// Error correction and interleaving.
	allCodewords := addECCAndInterleave(version, ecc, dataCodewords)

	// Draw codewords in zigzag order.
	bitIndex := 0
	totalBits := len(allCodewords) * 8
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
				if !isFunction[y][x] && bitIndex < totalBits {
					modules[y][x] = (allCodewords[bitIndex/8]>>uint(7-bitIndex%8))&1 != 0
					bitIndex++
				}
			}
		}
	}

	applyMask := func(mask int) {
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				if !isFunction[y][x] && maskCondition(mask, x, y) {
					modules[y][x] = !modules[y][x]
				}
			}
		}
	}

	mask := fixedMask
	if mask == -1 {
		bestPenalty := int(^uint(0) >> 1)
		for candidate := 0; candidate < 8; candidate++ {
			applyMask(candidate)
			drawFormatBits(candidate)
			penalty := penaltyScore(modules, size)
			if penalty < bestPenalty {
				bestPenalty = penalty
				mask = candidate
			}
			applyMask(candidate)
		}
	}
	applyMask(mask)
	drawFormatBits(mask)

	return &Code{Version: version, Size: size, ECC: ecc, Mask: mask, Modules: modules}
}

func alignmentPositions(version int) []int {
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

func maskCondition(mask, x, y int) bool {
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
	default:
		return false
	}
}

func penaltyScore(modules [][]bool, size int) int {
	penalty := 0
	dark := 0
	for y := 0; y < size; y++ {
		runColor := false
		runLength := 0
		for x := 0; x < size; x++ {
			if modules[y][x] == runColor {
				runLength++
				if runLength == 5 {
					penalty += 3
				} else if runLength > 5 {
					penalty++
				}
			} else {
				runColor = modules[y][x]
				runLength = 1
			}
			if modules[y][x] {
				dark++
			}
		}
	}
	for x := 0; x < size; x++ {
		runColor := false
		runLength := 0
		for y := 0; y < size; y++ {
			if modules[y][x] == runColor {
				runLength++
				if runLength == 5 {
					penalty += 3
				} else if runLength > 5 {
					penalty++
				}
			} else {
				runColor = modules[y][x]
				runLength = 1
			}
		}
	}
	for y := 0; y < size-1; y++ {
		for x := 0; x < size-1; x++ {
			color := modules[y][x]
			if color == modules[y][x+1] && color == modules[y+1][x] && color == modules[y+1][x+1] {
				penalty += 3
			}
		}
	}
	for y := 0; y < size; y++ {
		line := make([]bool, size)
		for x := 0; x < size; x++ {
			line[x] = modules[y][x]
		}
		penalty += finderPatternPenalty(line)
	}
	for x := 0; x < size; x++ {
		line := make([]bool, size)
		for y := 0; y < size; y++ {
			line[y] = modules[y][x]
		}
		penalty += finderPatternPenalty(line)
	}
	// Rule 4: dark module proportion.
	total := size * size
	// k = floor(|dark/total*100 - 50| / 5)
	deviation := abs(dark*100-total*50) / total
	penalty += (deviation / 5) * 10
	return penalty
}

// finderPatternPenalty implements penalty rule 3: the 1:1:3:1:1 dark/light
// pattern preceded or followed by four light modules, treating outside the
// line as light. It returns 40 times the number of occurrences.
func finderPatternPenalty(line []bool) int {
	size := len(line)
	extended := make([]bool, size+8)
	copy(extended[4:], line)
	count := 0
	pattern := [7]bool{true, false, true, true, true, false, true}
	for p := 0; p+7 <= len(extended); p++ {
		match := true
		for i := 0; i < 7; i++ {
			if extended[p+i] != pattern[i] {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		before := p >= 4
		if before {
			for i := p - 4; i < p; i++ {
				if extended[i] {
					before = false
					break
				}
			}
		}
		after := p+11 <= len(extended)
		if after {
			for i := p + 7; i < p+11; i++ {
				if extended[i] {
					after = false
					break
				}
			}
		}
		if before {
			count++
		}
		if after {
			count++
		}
	}
	return count * 40
}

// Reed-Solomon over GF(2^8) with primitive polynomial 0x11D.

func gfMultiply(x, y byte) byte {
	z := 0
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ (z >> 7 * 0x11D)
		z ^= int(y>>uint(i)&1) * int(x)
	}
	return byte(z)
}

func rsDivisor(degree int) []byte {
	result := make([]byte, degree)
	// Start with polynomial 1 (at the highest term).
	result[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			result[j] = gfMultiply(result[j], root)
			if j+1 < degree {
				result[j] ^= result[j+1]
			}
		}
		root = gfMultiply(root, 2)
	}
	return result
}

func rsRemainder(data, divisor []byte) []byte {
	result := make([]byte, len(divisor))
	for _, b := range data {
		factor := b ^ result[0]
		copy(result, result[1:])
		result[len(result)-1] = 0
		for i, coef := range divisor {
			result[i] ^= gfMultiply(coef, factor)
		}
	}
	return result
}

func addECCAndInterleave(version int, ecc ECCLevel, data []byte) []byte {
	idx := eccIndex(ecc)
	numBlocks := numErrorCorrectionBlocks[idx][version]
	blockECC := eccCodewordsPerBlock[idx][version]
	rawCodewords := numRawDataModules(version) / 8
	numShortBlocks := numBlocks - rawCodewords%numBlocks
	shortBlockLen := rawCodewords / numBlocks
	divisor := rsDivisor(blockECC)
	blocks := make([][]byte, numBlocks)
	offset := 0
	for i := 0; i < numBlocks; i++ {
		dataLen := shortBlockLen - blockECC
		if i >= numShortBlocks {
			dataLen++
		}
		block := make([]byte, 0, shortBlockLen+1)
		block = append(block, data[offset:offset+dataLen]...)
		offset += dataLen
		dataPart := block
		block = append(block, rsRemainder(dataPart, divisor)...)
		if i < numShortBlocks {
			// Insert a padding byte right before the ECC portion so that
			// interleaving skips it (matching the reference algorithm).
			block = append(block, 0)
			copy(block[shortBlockLen-blockECC+1:], block[shortBlockLen-blockECC:])
			block[shortBlockLen-blockECC] = 0
		}
		blocks[i] = block
	}
	result := make([]byte, 0, rawCodewords)
	for i := 0; i < len(blocks[0]); i++ {
		for j := 0; j < numBlocks; j++ {
			if i != shortBlockLen-blockECC || j >= numShortBlocks {
				result = append(result, blocks[j][i])
			}
		}
	}
	return result
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
