package qr

import (
	"errors"
	"fmt"
	"strings"
)

// Offline QR encoder (byte mode, error correction M) for ColdVault receive addresses.
// No network access: matrices and SVG are generated locally.

var ErrTooLong = errors.New("qr: payload too long for supported QR versions")

// ECC M block layout for versions 1-10.
type blockSpec struct {
	ecPerBlock int
	g1Blocks   int
	g1Data     int
	g2Blocks   int
	g2Data     int
}

var eccM = []blockSpec{
	{},
	{10, 1, 16, 0, 0},
	{16, 1, 28, 0, 0},
	{26, 1, 44, 0, 0},
	{18, 2, 32, 0, 0},
	{24, 2, 43, 0, 0},
	{16, 4, 27, 0, 0},
	{18, 4, 31, 0, 0},
	{22, 2, 38, 2, 39},
	{22, 3, 36, 2, 37},
	{26, 4, 43, 1, 44},
}

var alignPos = [][]int{
	{},
	{},
	{6, 18},
	{6, 22},
	{6, 26},
	{6, 30},
	{6, 34},
	{6, 22, 38},
	{6, 24, 42},
	{6, 26, 46},
	{6, 28, 50},
}

func dataCodewords(version int) int {
	s := eccM[version]
	return s.g1Blocks*s.g1Data + s.g2Blocks*s.g2Data
}

func charCountBits(version int) int {
	if version <= 9 {
		return 8
	}
	return 16
}

func byteCapacity(version int) int {
	bits := dataCodewords(version)*8 - 4 - charCountBits(version)
	if bits < 0 {
		return 0
	}
	return bits / 8
}

// Matrix is a square QR symbol. true = dark module.
type Matrix struct {
	Size    int
	Version int
	Mask    int
	Modules [][]bool
}

func (m *Matrix) Dark(x, y int) bool {
	return m.Modules[y][x]
}

type grid struct {
	size     int
	mod      [][]bool
	function [][]bool
}

func newGrid(size int) *grid {
	g := &grid{size: size, mod: make([][]bool, size), function: make([][]bool, size)}
	for i := 0; i < size; i++ {
		g.mod[i] = make([]bool, size)
		g.function[i] = make([]bool, size)
	}
	return g
}

func (g *grid) setFn(x, y int, dark bool) {
	if x < 0 || y < 0 || x >= g.size || y >= g.size {
		return
	}
	g.mod[y][x] = dark
	g.function[y][x] = true
}

func drawFinder(g *grid, cx, cy int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			x, y := cx+dx, cy+dy
			if x < 0 || y < 0 || x >= g.size || y >= g.size {
				continue
			}
			dist := abs(dx)
			if abs(dy) > dist {
				dist = abs(dy)
			}
			// dist 0,1 dark; 2 light; 3 dark; 4 light separator
			dark := dist != 2 && dist != 4
			g.setFn(x, y, dark)
		}
	}
}

func drawAlignment(g *grid, cx, cy int) {
	for dy := -2; dy <= 2; dy++ {
		for dx := -2; dx <= 2; dx++ {
			dist := abs(dx)
			if abs(dy) > dist {
				dist = abs(dy)
			}
			g.setFn(cx+dx, cy+dy, dist != 1)
		}
	}
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func drawFunctionPatterns(g *grid, version int) {
	size := g.size
	drawFinder(g, 3, 3)
	drawFinder(g, size-4, 3)
	drawFinder(g, 3, size-4)

	for i := 0; i < size; i++ {
		if !g.function[6][i] {
			g.setFn(i, 6, i%2 == 0)
		}
		if !g.function[i][6] {
			g.setFn(6, i, i%2 == 0)
		}
	}

	pos := alignPos[version]
	n := len(pos)
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			// Skip alignment patterns that overlap finder patterns.
			if (i == 0 && j == 0) || (i == 0 && j == n-1) || (i == n-1 && j == 0) {
				continue
			}
			drawAlignment(g, pos[j], pos[i])
		}
	}

	// Reserve format information modules (drawn later) and dark module.
	for i := 0; i < 9; i++ {
		if i != 6 {
			g.function[i][8] = true
			g.function[8][i] = true
		}
	}
	g.function[8][8] = true
	for i := 0; i < 8; i++ {
		g.function[8][size-1-i] = true
		g.function[size-1-i][8] = true
	}
	g.setFn(8, size-8, true)

	if version >= 7 {
		for i := 0; i < 18; i++ {
			a := size - 11 + i%3
			b := i / 3
			g.function[b][a] = true
			g.function[a][b] = true
		}
	}
}

func drawFormatBits(g *grid, mask int) {
	// ECC M format bits = 00.
	data := mask // ecl format bits for M are 0
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := ((data << 10) | rem) ^ 0x5412
	get := func(i int) bool { return ((bits >> i) & 1) != 0 }

	for i := 0; i <= 5; i++ {
		g.setFn(8, i, get(i))
	}
	g.setFn(8, 7, get(6))
	g.setFn(8, 8, get(7))
	g.setFn(7, 8, get(8))
	for i := 9; i < 15; i++ {
		g.setFn(14-i, 8, get(i))
	}

	size := g.size
	for i := 0; i < 8; i++ {
		g.setFn(size-1-i, 8, get(i))
	}
	for i := 8; i < 15; i++ {
		g.setFn(8, size-15+i, get(i))
	}
	g.setFn(8, size-8, true)
}

func drawVersionBits(g *grid, version int) {
	if version < 7 {
		return
	}
	rem := version
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	bits := version<<12 | rem
	size := g.size
	for i := 0; i < 18; i++ {
		bit := ((bits >> i) & 1) != 0
		a := size - 11 + i%3
		b := i / 3
		g.setFn(a, b, bit)
		g.setFn(b, a, bit)
	}
}

// GF(256) with primitive polynomial 0x11D.
var gfExp [512]byte
var gfLog [256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGenerator(degree int) []byte {
	poly := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(poly)+1)
		for j := 0; j < len(poly); j++ {
			next[j] ^= poly[j]
			next[j+1] ^= gfMul(poly[j], gfExp[i])
		}
		poly = next
	}
	return poly
}

func rsRemainder(data []byte, degree int) []byte {
	gen := rsGenerator(degree)
	res := make([]byte, degree)
	for _, b := range data {
		factor := b ^ res[0]
		copy(res, res[1:])
		res[degree-1] = 0
		for i := 0; i < degree; i++ {
			res[i] ^= gfMul(gen[i+1], factor)
		}
	}
	return res
}

func encodeData(payload []byte, version int) []byte {
	capacityBits := dataCodewords(version) * 8
	bits := make([]byte, 0, capacityBits)
	appendBits := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, byte((val>>i)&1))
		}
	}
	appendBits(0b0100, 4) // byte mode
	appendBits(len(payload), charCountBits(version))
	for _, b := range payload {
		appendBits(int(b), 8)
	}
	// Terminator
	term := 4
	if capacityBits-len(bits) < term {
		term = capacityBits - len(bits)
	}
	for i := 0; i < term; i++ {
		bits = append(bits, 0)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}
	data := make([]byte, 0, dataCodewords(version))
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b = (b << 1) | bits[i+j]
		}
		data = append(data, b)
	}
	pad := []byte{0xEC, 0x11}
	pi := 0
	for len(data) < dataCodewords(version) {
		data = append(data, pad[pi%2])
		pi++
	}
	return data
}

func addECCAndInterleave(data []byte, version int) []byte {
	spec := eccM[version]
	type block struct {
		data []byte
		ecc  []byte
	}
	var blocks []block
	offset := 0
	for i := 0; i < spec.g1Blocks; i++ {
		d := data[offset : offset+spec.g1Data]
		offset += spec.g1Data
		blocks = append(blocks, block{d, rsRemainder(d, spec.ecPerBlock)})
	}
	for i := 0; i < spec.g2Blocks; i++ {
		d := data[offset : offset+spec.g2Data]
		offset += spec.g2Data
		blocks = append(blocks, block{d, rsRemainder(d, spec.ecPerBlock)})
	}
	maxData := spec.g1Data
	if spec.g2Data > maxData {
		maxData = spec.g2Data
	}
	var out []byte
	for i := 0; i < maxData; i++ {
		for _, b := range blocks {
			if i < len(b.data) {
				out = append(out, b.data[i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for _, b := range blocks {
			out = append(out, b.ecc[i])
		}
	}
	return out
}

func placeData(g *grid, codewords []byte) {
	size := g.size
	bitIndex := 0
	totalBits := len(codewords) * 8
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
				if g.function[y][x] {
					continue
				}
				dark := false
				if bitIndex < totalBits {
					dark = ((codewords[bitIndex>>3] >> (7 - (bitIndex & 7))) & 1) != 0
					bitIndex++
				}
				g.mod[y][x] = dark
			}
		}
	}
}

func maskBit(mask, x, y int) bool {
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
		return (x/3+y/2)%2 == 0
	case 5:
		return (x*y)%2+(x*y)%3 == 0
	case 6:
		return ((x*y)%2+(x*y)%3)%2 == 0
	case 7:
		return ((x+y)%2+(x*y)%3)%2 == 0
	}
	return false
}

func applyMask(g *grid, mask int) {
	for y := 0; y < g.size; y++ {
		for x := 0; x < g.size; x++ {
			if !g.function[y][x] && maskBit(mask, x, y) {
				g.mod[y][x] = !g.mod[y][x]
			}
		}
	}
}

func penalty(g *grid) int {
	size := g.size
	score := 0
	// N1: runs of 5+
	runScore := func(get func(i int) bool) {
		run := 1
		prev := get(0)
		for i := 1; i < size; i++ {
			v := get(i)
			if v == prev {
				run++
			} else {
				if run >= 5 {
					score += 3 + (run - 5)
				}
				run = 1
				prev = v
			}
		}
		if run >= 5 {
			score += 3 + (run - 5)
		}
	}
	for y := 0; y < size; y++ {
		yy := y
		runScore(func(i int) bool { return g.mod[yy][i] })
	}
	for x := 0; x < size; x++ {
		xx := x
		runScore(func(i int) bool { return g.mod[i][xx] })
	}
	// N2: 2x2
	for y := 0; y < size-1; y++ {
		for x := 0; x < size-1; x++ {
			c := g.mod[y][x]
			if c == g.mod[y][x+1] && c == g.mod[y+1][x] && c == g.mod[y+1][x+1] {
				score += 3
			}
		}
	}
	// N3: finder-like patterns
	pattern := []bool{true, false, true, true, true, false, true}
	match := func(get func(i int) bool, start int) bool {
		for i := 0; i < 7; i++ {
			if get(start+i) != pattern[i] {
				return false
			}
		}
		return true
	}
	light := func(get func(i int) bool, start, end int) bool {
		for i := start; i < end; i++ {
			if i < 0 || i >= size {
				continue
			}
			if get(i) {
				return false
			}
		}
		return true
	}
	checkLine := func(get func(i int) bool) {
		for i := 0; i <= size-7; i++ {
			if !match(get, i) {
				continue
			}
			before := i >= 4 && light(get, i-4, i)
			after := i+7+4 <= size && light(get, i+7, i+11)
			if before || after {
				score += 40
			}
		}
	}
	for y := 0; y < size; y++ {
		yy := y
		checkLine(func(i int) bool { return g.mod[yy][i] })
	}
	for x := 0; x < size; x++ {
		xx := x
		checkLine(func(i int) bool { return g.mod[i][xx] })
	}
	// N4: dark proportion
	dark := 0
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if g.mod[y][x] {
				dark++
			}
		}
	}
	total := size * size
	percent := dark * 100 / total
	k := abs(percent-50) / 5
	score += k * 10
	return score
}

func cloneGrid(g *grid) *grid {
	c := newGrid(g.size)
	for y := 0; y < g.size; y++ {
		copy(c.mod[y], g.mod[y])
		copy(c.function[y], g.function[y])
	}
	return c
}

// Encode builds a QR matrix for text using byte mode and ECC level M.
func Encode(text string) (*Matrix, error) {
	payload := []byte(text)
	version := 0
	for v := 1; v <= 10; v++ {
		if len(payload) <= byteCapacity(v) {
			version = v
			break
		}
	}
	if version == 0 {
		return nil, ErrTooLong
	}
	size := version*4 + 17
	data := encodeData(payload, version)
	codewords := addECCAndInterleave(data, version)

	base := newGrid(size)
	drawFunctionPatterns(base, version)
	placeData(base, codewords)
	drawVersionBits(base, version)

	bestMask := 0
	bestScore := int(^uint(0) >> 1)
	var best *grid
	for mask := 0; mask < 8; mask++ {
		cand := cloneGrid(base)
		applyMask(cand, mask)
		drawFormatBits(cand, mask)
		sc := penalty(cand)
		if sc < bestScore {
			bestScore = sc
			bestMask = mask
			best = cand
		}
	}
	return &Matrix{Size: size, Version: version, Mask: bestMask, Modules: best.mod}, nil
}

// SVG renders a high-contrast QR with a 4-module white quiet zone.
func SVG(m *Matrix, pixelPerModule int) string {
	if pixelPerModule < 1 {
		pixelPerModule = 8
	}
	quiet := 4
	dim := (m.Size + quiet*2) * pixelPerModule
	var b strings.Builder
	fmt.Fprintf(&b, "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 %d %d\" width=\"%d\" height=\"%d\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR code\">", dim, dim, dim, dim)
	fmt.Fprintf(&b, "<rect width=\"%d\" height=\"%d\" fill=\"#ffffff\"/>", dim, dim)
	b.WriteString("<path fill=\"#000000\" d=\"")
	for y := 0; y < m.Size; y++ {
		for x := 0; x < m.Size; x++ {
			if !m.Modules[y][x] {
				continue
			}
			px := (x + quiet) * pixelPerModule
			py := (y + quiet) * pixelPerModule
			fmt.Fprintf(&b, "M%d %dh%dv%dh-%dz", px, py, pixelPerModule, pixelPerModule, pixelPerModule)
		}
	}
	b.WriteString("\"/>")
	b.WriteString("</svg>")
	return b.String()
}

// Rows returns the matrix as strings of '1' (dark) and '0' (light), useful for tests and the ST7789 preview.
func Rows(m *Matrix) []string {
	rows := make([]string, m.Size)
	for y := 0; y < m.Size; y++ {
		var b strings.Builder
		for x := 0; x < m.Size; x++ {
			if m.Modules[y][x] {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
		rows[y] = b.String()
	}
	return rows
}
