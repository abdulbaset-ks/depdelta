// Package inflate decompresses DEFLATE (RFC 1951) and gzip (RFC 1952) data
// faster than compress/flate and compress/gzip: most of an inspection is
// spent unpacking archives.
//
// It works in two ways. While there is enough input and output room, a fast
// loop decodes from a 64-bit bit buffer. Near the end of either, and for
// everything that is not valid, it falls back to a loop that reads the input
// one byte at a time, exactly like compress/flate does. So it accepts the
// same data, gives the same bytes and fails with the same errors; the tests
// compare the two.
package inflate

import (
	"bufio"
	"compress/flate"
	"encoding/binary"
	"io"
	"math/bits"
)

const (
	window   = 32 << 10 // how far back a match can reach
	outSize  = window + 96<<10
	inSize   = 64 << 10
	maxMatch = 258

	litBits  = 11 // bits looked up at once
	distBits = 8
	maxCode  = 15 // longest Huffman code

	// Room for the first table and one second table for each of its entries
	// that need one. Such an entry stands for at least two codes, so there are
	// at most half as many as symbols.
	litSize  = 1<<litBits + 144<<(maxCode-litBits)
	distSize = 1<<distBits + 16<<(maxCode-distBits)

	maxLit, maxDist = 286, 30
	endOfBlock      = 256
)

// A table entry tells what a code stands for:
//
//	bits 0-5    bits used up: the code and the extra bits after it
//	bits 6-9    how many of them are extra bits
//	bit  10     a literal byte
//	bit  11     none of the usual: see the next three
//	bit  12     the rest of the code is looked up in a second table
//	bit  13     end of block
//	bit  14     a symbol that must not occur
//	bits 16-31  the literal, the length or distance before the extra bits, or
//	            the start of the second table
//
// Zero bits used up means no code starts with these bits.
const (
	usedMask   = 63
	extraShift = 6
	extraMask  = 15
	isLiteral  = 1 << 10
	isSpecial  = 1 << 11
	isLink     = 1 << 12
	isEnd      = 1 << 13
	isBad      = 1 << 14
	valueShift = 16
)

var (
	litSymbols  [288]uint32 // entries without the length of the code
	distSymbols [32]uint32
	lenSymbols  [19]uint32

	fixedLit  [litSize]uint32
	fixedDist [distSize]uint32
)

func init() {
	for i := range 256 {
		litSymbols[i] = uint32(i)<<valueShift | isLiteral
	}
	litSymbols[endOfBlock] = isSpecial | isEnd
	base := 3
	for i := range 28 { // symbols 257 to 284
		extra := max(0, i/4-1)
		litSymbols[257+i] = uint32(base)<<valueShift | uint32(extra)<<extraShift
		base += 1 << extra
	}
	litSymbols[285] = maxMatch << valueShift
	litSymbols[286], litSymbols[287] = isSpecial|isBad, isSpecial|isBad
	base = 1
	for i := range maxDist {
		extra := max(0, i/2-1)
		distSymbols[i] = uint32(base)<<valueShift | uint32(extra)<<extraShift
		base += 1 << extra
	}
	distSymbols[30], distSymbols[31] = isSpecial|isBad, isSpecial|isBad

	for i := range lenSymbols {
		lenSymbols[i] = uint32(i) << valueShift
	}

	var lens [288]uint8
	for i := range lens {
		switch {
		case i < 144:
			lens[i] = 8
		case i < 256:
			lens[i] = 9
		case i < 280:
			lens[i] = 7
		default:
			lens[i] = 8
		}
	}
	build(fixedLit[:], litBits, lens[:], litSymbols[:])
	for i := range 32 {
		lens[i] = 5
	}
	build(fixedDist[:], distBits, lens[:32], distSymbols[:])
}

// build fills a decoding table from code lengths. It reports false for a set of lengths that is not a complete code. Two
// exceptions are allowed, as in compress/flate: no code at all, and a single
// code of one bit.
//
// shortest is the length of the shortest code, more the number of bits a
// second table is looked up with.
func build(table []uint32, root uint, lens []uint8, symbols []uint32) (shortest, more uint, ok bool) {
	var count [maxCode + 1]int
	for _, n := range lens {
		count[n&maxCode]++
	}
	count[0] = 0
	longest := uint(0)
	for n := uint(1); n <= maxCode; n++ {
		if count[n] > 0 {
			longest = n
			if shortest == 0 {
				shortest = n
			}
		}
	}
	first := table[:1<<root]
	if longest == 0 {
		for i := range first {
			first[i] = isSpecial
		}
		return 0, 0, true
	}
	var next [maxCode + 2]int
	code := 0
	for n := uint(1); n <= longest; n++ {
		code <<= 1
		next[n] = code
		code += count[n]
	}
	if code != 1<<longest {
		if code != 1 || longest != 1 {
			return 0, 0, false
		}
		for i := range first {
			first[i] = isSpecial
		}
	}
	// Every code longer than root bits continues in a table for its first
	// root bits. They come after all shorter codes.
	free := uint32(1 << root)
	if longest > root {
		more = longest - root
		for j := next[root+1] >> 1; j < 1<<root; j++ {
			first[bits.Reverse16(uint16(j))>>(16-root)] = free<<valueShift | isSpecial | isLink | uint32(root)
			free += 1 << more
		}
	}
	for sym, l := range lens {
		if l == 0 {
			continue
		}
		n := uint(l)
		code := bits.Reverse16(uint16(next[n])) >> (16 - n)
		next[n]++
		e := symbols[sym] + uint32(n) + symbols[sym]>>extraShift&extraMask
		if n <= root {
			for i := uint(code); i < 1<<root; i += 1 << n {
				first[i] = e
			}
			continue
		}
		start := first[uint(code)&(1<<root-1)] >> valueShift
		second := table[start : start+1<<more]
		for i := uint(code) >> root; i < 1<<more; i += 1 << (n - root) {
			second[i] = e
		}
	}
	return shortest, more, true
}

// Reader decompresses a DEFLATE stream.
type Reader struct {
	in     *bufio.Reader
	offset int64 // bytes taken from in, for error messages

	b  uint64 // bits taken from in and not yet used, lowest first
	nb uint

	lit               *[litSize]uint32
	dist              *[distSize]uint32
	litMin, distMin   uint // bits needed before the first look at a table
	litMore, distMore uint // bits looked up in the second tables

	out      []byte
	from, to int // out[from:to] is ready for the caller

	state    int
	final    bool
	left     int // rest of a stored block
	err      error
	dynLit   [litSize]uint32
	dynDist  [distSize]uint32
	lens     [maxLit + maxDist]uint8
	lenTable [1 << 7]uint32
}

const (
	atBlock = iota
	inHuffman
	inStored
)

// NewReader returns a Reader for the DEFLATE stream in r.
func NewReader(r io.Reader) *Reader {
	z := &Reader{out: make([]byte, outSize), in: bufio.NewReaderSize(nil, inSize)}
	z.Reset(r)
	return z
}

// Reset starts over with the stream in r, keeping the buffers.
func (z *Reader) Reset(r io.Reader) {
	z.in.Reset(r)
	z.restart()
}

// restart begins a new stream where the last one ended.
func (z *Reader) restart() {
	z.offset, z.b, z.nb, z.from, z.to, z.state, z.final, z.left, z.err = 0, 0, 0, 0, 0, atBlock, false, 0, nil
}

func (z *Reader) Read(p []byte) (int, error) {
	b, err := z.next(len(p))
	return copy(p, b), err
}

// next returns up to n bytes of output. They are only valid until the next
// call.
func (z *Reader) next(n int) ([]byte, error) {
	for z.from == z.to {
		if z.err != nil {
			return nil, z.err
		}
		z.fill()
	}
	b := z.out[z.from:min(z.to, z.from+n)]
	if z.from += len(b); z.from == z.to {
		return b, z.err
	}
	return b, nil
}

// fill decodes until the output buffer is almost full or the stream ends.
// Everything decoded so far was read by the caller.
func (z *Reader) fill() {
	if z.to > window {
		copy(z.out, z.out[z.to-window:z.to])
		z.from, z.to = window, window
	}
	for z.err == nil && z.to < len(z.out)-fastOutput {
		switch z.state {
		case atBlock:
			z.err = z.block()
		case inStored:
			z.err = z.copyStored()
		case inHuffman:
			if z.fast(); z.state == inHuffman {
				z.err = z.slow()
			} else {
				z.err = z.endBlock()
			}
		}
	}
}

func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (z *Reader) corrupt() error { return flate.CorruptInputError(z.offset) }

// need reads until at least n bits are there, and no byte more.
func (z *Reader) need(n uint) error {
	for z.nb < n {
		c, err := z.in.ReadByte()
		if err != nil {
			return unexpected(err)
		}
		z.offset++
		z.b |= uint64(c) << z.nb
		z.nb += 8
	}
	return nil
}

func (z *Reader) take(n uint) int {
	v := int(z.b & (1<<n - 1))
	z.b >>= n
	z.nb -= n
	return v
}

// bitsOf reads n bits.
func (z *Reader) bitsOf(n uint) (int, error) {
	if err := z.need(n); err != nil {
		return 0, err
	}
	return z.take(n), nil
}

func (z *Reader) endBlock() error {
	z.state = atBlock
	if z.final {
		return io.EOF
	}
	return nil
}

func (z *Reader) block() error {
	head, err := z.bitsOf(3)
	if err != nil {
		return err
	}
	z.final = head&1 != 0
	switch head >> 1 {
	case 0:
		z.b, z.nb = 0, 0 // the rest of the byte is not used
		var size [4]byte
		n, err := io.ReadFull(z.in, size[:])
		z.offset += int64(n)
		if err != nil {
			return unexpected(err)
		}
		z.left = int(binary.LittleEndian.Uint16(size[:]))
		if binary.LittleEndian.Uint16(size[2:]) != ^uint16(z.left) {
			return z.corrupt()
		}
		if z.left == 0 {
			return z.endBlock()
		}
		z.state = inStored
	case 1:
		z.lit, z.dist = &fixedLit, &fixedDist
		z.litMin, z.distMin = 7, 5
		z.state = inHuffman
	case 2:
		if err := z.readTables(); err != nil {
			return err
		}
		z.lit, z.dist = &z.dynLit, &z.dynDist
		z.state = inHuffman
	default:
		return z.corrupt()
	}
	return nil
}

func (z *Reader) copyStored() error {
	n, err := io.ReadFull(z.in, z.out[z.to:min(len(z.out), z.to+z.left)])
	z.offset += int64(n)
	z.to += n
	z.left -= n
	if err != nil {
		return unexpected(err)
	}
	if z.left == 0 {
		return z.endBlock()
	}
	return nil
}

var lenOrder = [19]uint8{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

// readTables reads the codes of a dynamic Huffman block.
func (z *Reader) readTables() error {
	if err := z.need(5 + 5 + 4); err != nil {
		return err
	}
	nlit, ndist, nlen := z.take(5)+257, z.take(5)+1, z.take(4)+4
	if nlit > maxLit || ndist > maxDist {
		return z.corrupt()
	}
	var lens [19]uint8
	for _, i := range lenOrder[:nlen] {
		n, err := z.bitsOf(3)
		if err != nil {
			return err
		}
		lens[i] = uint8(n)
	}
	shortest, _, ok := build(z.lenTable[:], 7, lens[:], lenSymbols[:])
	if !ok {
		return z.corrupt()
	}
	for i := z.fastLengths(nlit+ndist, shortest); i < nlit+ndist; {
		e, err := z.symbol(z.lenTable[:], 7, shortest, 0)
		if err != nil {
			return err
		}
		n := uint8(e >> valueShift)
		if n < 16 {
			z.lens[i] = n
			i++
			continue
		}
		repeat, extra, l := 3, uint(2), uint8(0)
		switch n {
		case 16:
			if i == 0 {
				return z.corrupt()
			}
			l = z.lens[i-1]
		case 17:
			extra = 3
		case 18:
			repeat, extra = 11, 7
		}
		more, err := z.bitsOf(extra)
		if err != nil {
			return err
		}
		repeat += more
		if i+repeat > nlit+ndist {
			return z.corrupt()
		}
		for range repeat {
			z.lens[i] = l
			i++
		}
	}
	if z.litMin, z.litMore, ok = build(z.dynLit[:], litBits, z.lens[:nlit], litSymbols[:]); !ok {
		return z.corrupt()
	}
	if z.distMin, z.distMore, ok = build(z.dynDist[:], distBits, z.lens[nlit:nlit+ndist], distSymbols[:]); !ok {
		return z.corrupt()
	}
	// Every block has the end-of-block code, so that many bits can always be
	// read without going beyond the end of the stream.
	z.litMin = max(z.litMin, uint(z.lens[endOfBlock]))
	return nil
}

// fastLengths reads the n code lengths of a dynamic block when there is
// ample input, and returns how many it read: n, or none if they are not valid.
func (z *Reader) fastLengths(n int, shortest uint) int {
	in, _ := z.in.Peek(z.in.Buffered())
	if len(in) < 2*n+16 || shortest == 0 { // a length takes at most 7+7 bits
		return 0
	}
	b, nb, pos := z.b, z.nb, 0
	for i := 0; i < n; {
		b |= binary.LittleEndian.Uint64(in[pos:]) << (nb & 63)
		pos += int(^nb >> 3 & 7)
		nb |= 56
		e := z.lenTable[b&(1<<7-1)]
		if e&usedMask == 0 {
			return 0
		}
		b >>= e & usedMask
		nb -= uint(e & usedMask)
		l := uint8(e >> valueShift)
		if l < 16 {
			z.lens[i] = l
			i++
			continue
		}
		repeat, extra := 3, uint(l-14) // 2 or 3 more bits
		if l == 18 {
			repeat, extra = 11, 7
		}
		if l == 16 {
			if i == 0 {
				return 0
			}
			l = z.lens[i-1]
		} else {
			l = 0
		}
		repeat += int(b & (1<<extra - 1))
		b >>= extra
		nb -= extra
		if i+repeat > n {
			return 0
		}
		for range repeat {
			z.lens[i] = l
			i++
		}
	}
	z.giveBack(b, nb, pos)
	return n
}

// giveBack sets the input position after a fast loop that took pos bytes of
// the buffered input: the whole bytes in b that were not used stay there.
func (z *Reader) giveBack(b uint64, nb uint, pos int) {
	back := min(int(nb>>3), pos)
	pos -= back
	nb -= uint(back) * 8
	z.b, z.nb = b&(1<<nb-1), nb
	z.offset += int64(pos)
	_, _ = z.in.Discard(pos)
}

// symbol decodes one code, reading no more bytes than it takes, and returns
// its table entry. Extra bits are left for the caller.
func (z *Reader) symbol(table []uint32, root, shortest, more uint) (uint32, error) {
	for n := shortest; ; {
		if err := z.need(n); err != nil {
			return 0, err
		}
		// Missing bits are zero, which stands for the shortest code that
		// starts with the bits there are. So n is never too large.
		e := table[z.b&(1<<root-1)]
		if e&isLink != 0 {
			e = table[uint64(e>>valueShift)+z.b>>root&(1<<more-1)]
		}
		n = uint(e&usedMask - e>>extraShift&extraMask)
		if n == 0 {
			return 0, z.corrupt()
		}
		if n <= z.nb {
			z.take(n)
			return e, nil
		}
	}
}

// slow decodes at least one symbol, and more until there is enough input
// for fast.
func (z *Reader) slow() error {
	for z.state == inHuffman && z.to < len(z.out)-fastOutput {
		e, err := z.symbol(z.lit[:], litBits, z.litMin, z.litMore)
		if err != nil {
			return err
		}
		if e&isLiteral != 0 {
			z.out[z.to] = byte(e >> valueShift)
			z.to++
		} else if e&isEnd != 0 {
			return z.endBlock()
		} else if err := z.match(e); err != nil {
			return err
		}
		if z.in.Buffered() > fastInput {
			return nil
		}
	}
	return nil
}

// match decodes the rest of a match after its length code e, and copies it.
func (z *Reader) match(e uint32) error {
	if e&isBad != 0 {
		return z.corrupt()
	}
	extra, err := z.bitsOf(uint(e >> extraShift & extraMask))
	if err != nil {
		return err
	}
	length := int(e>>valueShift) + extra
	if e, err = z.symbol(z.dist[:], distBits, z.distMin, z.distMore); err != nil {
		return err
	}
	if e&isBad != 0 {
		return z.corrupt()
	}
	if extra, err = z.bitsOf(uint(e >> extraShift & extraMask)); err != nil {
		return err
	}
	dist := int(e>>valueShift) + extra
	if dist > min(z.to, window) {
		return z.corrupt()
	}
	for range length {
		z.out[z.to] = z.out[z.to-dist]
		z.to++
	}
	return nil
}

const (
	// fastInput is the input fast needs for one round: two refills of up to 8
	// bytes each.
	fastInput = 16
	// fastOutput is the output room one round needs: a few literals, the
	// longest match and what the copy writes past its end.
	fastOutput = 4 + maxMatch + 16
)

// fast decodes while there is ample input and room. It stops before a
// symbol that is not valid.
//
// Only the low 6 bits of nb count here: subtracting a whole table entry
// takes the bits it used up from them.
func (z *Reader) fast() {
	in, _ := z.in.Peek(z.in.Buffered())
	out, o, limit := z.out, z.to, len(z.out)-fastOutput
	lit, dist := z.lit, z.dist
	litMore, distMore := uint64(1)<<z.litMore-1, uint64(1)<<z.distMore-1
	b, nb := z.b, z.nb
	pos, last := 0, len(in)-fastInput
	for pos <= last && o < limit {
		// Fill b to at least 56 bits. The bits above nb may already be there;
		// they are the same bits.
		b |= binary.LittleEndian.Uint64(in[pos:]) << (nb & 63)
		pos += int(^nb >> 3 & 7)
		nb |= 56
		e := lit[b&(1<<litBits-1)]
	next:
		// Up to three literals of 11 bits, then a refill for the longest match:
		// 15+5 bits of length and 15+13 bits of distance.
		if e&isLiteral != 0 {
			b >>= e & usedMask
			nb -= uint(e)
			out[o] = byte(e >> valueShift)
			o++
			e = lit[b&(1<<litBits-1)]
			if e&isLiteral != 0 {
				b >>= e & usedMask
				nb -= uint(e)
				out[o] = byte(e >> valueShift)
				o++
				e = lit[b&(1<<litBits-1)]
				if e&isLiteral != 0 {
					b >>= e & usedMask
					nb -= uint(e)
					out[o] = byte(e >> valueShift)
					o++
					continue
				}
			}
			b |= binary.LittleEndian.Uint64(in[pos:]) << (nb & 63)
			pos += int(^nb >> 3 & 7)
			nb |= 56
		}
		startB, startN := b, nb
		if e&isSpecial != 0 {
			if e&isLink != 0 {
				e = lit[uint64(e>>valueShift)+b>>litBits&litMore]
			}
			if e&isLiteral != 0 {
				b >>= e & usedMask
				nb -= uint(e)
				out[o] = byte(e >> valueShift)
				o++
				continue
			}
			if e&isEnd != 0 {
				b >>= e & usedMask
				nb -= uint(e)
				z.state = atBlock
				break
			}
			if e&isSpecial != 0 {
				break // slow reports the error
			}
		}
		used := e & usedMask
		length := int(e>>valueShift) + int(b&(1<<used-1)>>((used-e>>extraShift&extraMask)&63))
		b >>= used
		nb -= uint(e)

		e = dist[b&(1<<distBits-1)]
		if e&isSpecial != 0 {
			if e&isLink != 0 {
				e = dist[uint64(e>>valueShift)+b>>distBits&distMore]
			}
			if e&isSpecial != 0 {
				b, nb = startB, startN
				break
			}
		}
		used = e & usedMask
		d := int(e>>valueShift) + int(b&(1<<used-1)>>((used-e>>extraShift&extraMask)&63))
		if d > o || d > window {
			b, nb = startB, startN
			break
		}
		b >>= used
		nb -= uint(e)

		// Look up the next symbol now: the processor can do it while it copies.
		more := pos <= last
		if more {
			b |= binary.LittleEndian.Uint64(in[pos:]) << (nb & 63)
			pos += int(^nb >> 3 & 7)
			nb |= 56
			e = lit[b&(1<<litBits-1)]
		}

		s, end := o-d, o+length
		if d >= 16 {
			for {
				from, to := out[s:s+16:s+16], out[o:o+16:o+16]
				x, y := binary.LittleEndian.Uint64(from), binary.LittleEndian.Uint64(from[8:])
				binary.LittleEndian.PutUint64(to, x)
				binary.LittleEndian.PutUint64(to[8:], y)
				s += 16
				o += 16
				if o >= end {
					break
				}
			}
		} else if d >= 8 {
			for o < end {
				binary.LittleEndian.PutUint64(out[o:], binary.LittleEndian.Uint64(out[s:]))
				s += 8
				o += 8
			}
		} else if d == 1 {
			v := uint64(out[s]) * 0x0101010101010101
			for o < end {
				binary.LittleEndian.PutUint64(out[o:], v)
				o += 8
			}
		} else {
			for o < end {
				out[o] = out[s]
				s++
				o++
			}
		}
		o = end
		if more && pos <= last && o < limit {
			goto next
		}
	}
	z.to = o
	z.giveBack(b, nb&63, pos)
}
