package dynqpack

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// recording is what Chrome 158 sent on one connection, in testdata: its encoder
// stream and the field sections of its request streams.
type recording struct {
	capacity, blocked uint64
	acknowledged      bool // the server acknowledged each section before the next request
	encoderStream     []byte
	sections          [][]byte
}

func readRecording(t *testing.T, name string) recording {
	f, err := os.Open("testdata/" + name)
	require.NoError(t, err)
	defer f.Close()
	var r recording
	scanner := bufio.NewScanner(f)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		key, value, _ := strings.Cut(scanner.Text(), " ")
		if key == "peer" {
			parts := strings.Fields(value)
			r.capacity, _ = strconv.ParseUint(parts[0], 10, 64)
			r.blocked, _ = strconv.ParseUint(parts[1], 10, 64)
			r.acknowledged = parts[2] == "true"
			continue
		}
		data, err := hex.DecodeString(value)
		require.NoError(t, err)
		if key == "encoder" {
			r.encoderStream = data
		} else {
			r.sections = append(r.sections, data)
		}
	}
	return r
}

func TestChromeRecordings(t *testing.T) {
	files, err := os.ReadDir("testdata")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, file := range files {
		t.Run(file.Name(), func(t *testing.T) {
			r := readRecording(t, file.Name())
			var acks bytes.Buffer
			decoder := NewDecoder(r.capacity, 1<<16, func(b []byte) { acks.Write(b) })
			encoder := NewEncoder()
			encoder.SetPeer(r.capacity, r.blocked)
			instructions := bytes.NewReader(r.encoderStream)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var sent []byte
			for i, section := range r.sections {
				if i == 1 {
					encoder.SetPeer(r.capacity, r.blocked) // the settings replaced the remembered ones
				}
				for {
					required, err := requiredBy(decoder, section)
					require.NoError(t, err)
					if decoder.table.inserted() >= required {
						break
					}
					first, err := instructions.ReadByte()
					require.NoError(t, err)
					require.NoError(t, decoder.instruction(instructions, first))
				}
				fields, err := decoder.Decode(ctx, uint64(4*i), section)
				require.NoError(t, err)
				require.Equal(t, ":method", fields[0].Name)

				out, block := encoder.Encode(uint64(4*i), fields)
				sent = append(sent, out...)
				require.Equal(t, hex.EncodeToString(section), hex.EncodeToString(block), "section %d: %v", i, fields)
				require.True(t, bytes.HasPrefix(r.encoderStream, sent), "section %d", i)
				if r.acknowledged && section[0] != 0 {
					ack := appendInteger(nil, 0x80, 7, uint64(4*i))
					require.Error(t, encoder.ReadInstructions(bytes.NewReader(ack))) // EOF
				}
			}
		})
	}
}

func requiredBy(d *Decoder, section []byte) (uint64, error) {
	encoded, err := readInteger(bytes.NewReader(section[1:]), section[0], 8)
	if err != nil {
		return 0, err
	}
	return d.requiredInsertCount(encoded)
}

// TestRoundTrip exercises evictions, blocking and both directions of the streams.
func TestRoundTrip(t *testing.T) {
	encoder := NewEncoder()
	encoder.SetPeer(300, 2)
	toDecoder, toEncoder := make(chan []byte, 1000), make(chan []byte, 1000)
	decoder := NewDecoder(300, 1000, func(b []byte) { toEncoder <- slices.Clone(b) })
	go func() { _ = decoder.ReadInstructions(bufio.NewReader(chanReader{toDecoder})) }()
	go func() { _ = encoder.ReadInstructions(bufio.NewReader(chanReader{toEncoder})) }()
	defer close(toDecoder)
	defer close(toEncoder)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := range 2000 {
		fields := []field{
			{Name: ":method", Value: "GET"},
			{Name: ":path", Value: "/" + strconv.Itoa(i%7)},
			{Name: "x-" + strconv.Itoa(i%5), Value: strconv.Itoa(i % 11)},
			{Name: "x-long", Value: strings.Repeat("é", i%200)},
			{Name: "accept", Value: "*/*"},
		}
		instructions, block := encoder.Encode(uint64(4*i), fields)
		go func() {
			if len(instructions) > 0 {
				toDecoder <- instructions
			}
		}()
		got, err := decoder.Decode(ctx, uint64(4*i), block)
		require.NoError(t, err)
		require.Equal(t, fields, got)
	}
}

type chanReader struct{ c chan []byte }

func (r chanReader) Read(p []byte) (int, error) {
	b, ok := <-r.c
	if !ok {
		return 0, os.ErrClosed
	}
	return copy(p, b), nil
}

func TestDecodeBlocksUntilCanceled(t *testing.T) {
	decoder := NewDecoder(4096, 1000, func([]byte) {})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err := decoder.Decode(ctx, 0, []byte{2, 0, 0x80})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestDecodeAfterCancellation(t *testing.T) {
	var sent []byte
	decoder := NewDecoder(4096, 1000, func(b []byte) { sent = append(sent, b...) })
	_ = decoder.ReadInstructions(bytes.NewReader([]byte{0x3f, 0xe1, 0x1f, 0x41, 'a', 1, 'b'}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	decoder.Cancel(4)
	_, err := decoder.Decode(ctx, 4, []byte{2, 0, 0x80})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, []byte{0x44}, sent) // and no acknowledgment
}

func TestDecodeStopsAtLimit(t *testing.T) {
	decoder := NewDecoder(4096, 1000, func([]byte) {})
	fields, err := decoder.Decode(context.Background(), 0, append([]byte{0, 0}, bytes.Repeat([]byte{0xd1}, 100000)...))
	require.NoError(t, err)
	require.Len(t, fields, 1000/42+1) // :method GET counts as 42 bytes
}

func TestEncoderWithoutDynamicTable(t *testing.T) {
	encoder := NewEncoder()
	encoder.SetPeer(0, 0)
	instructions, _ := encoder.Encode(0, []field{{Name: "a", Value: "b"}})
	require.Empty(t, instructions)
}

func FuzzDecoder(f *testing.F) {
	f.Add([]byte{0x3f, 0xe1, 0x1f, 0xc1, 1, 'a'}, []byte{2, 0, 0x80})
	f.Add([]byte{}, []byte{0, 0, 0xd1, 0x51, 1, 'a', 0x10, 0x00})
	f.Fuzz(func(t *testing.T, instructions, section []byte) {
		decoder := NewDecoder(4096, 1000, func([]byte) {})
		_ = decoder.ReadInstructions(bytes.NewReader(instructions))
		if decoder.table.used > decoder.table.capacity {
			t.Fatal("table too large")
		}
		if required, err := requiredBy(decoder, section); err == nil && required <= decoder.table.inserted() {
			_, _ = decoder.Decode(context.Background(), 0, section)
		}
		_ = NewEncoder().ReadInstructions(bytes.NewReader(section))
	})
}
