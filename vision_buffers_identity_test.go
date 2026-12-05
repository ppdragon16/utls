// SPDX-License-Identifier: AGPL-3.0-only

package tls

import (
	"bytes"
	"io"
	"testing"
)

// TestVisionReadBuffersIdentityIsStable pins the invariant XTLS Vision relies
// on to hand a connection over to direct copy: the object VisionReadBuffers
// reports for rawInput is the same one for the connection's whole life, and the
// bytes a read consumes land in it.
//
// Upstream had to fix the opposite shape: once rawInput became a pooled
// *bytes.Buffer that the record layer re-points on every read, the buffer Vision
// captured in NewConn was empty by the handoff while the live one held the
// records after the direct frame, and those bytes were dropped (kdae
// fix/vision-pooled-rawinput-tracking). This fork keeps one BytesBuffer object
// and moves data through it in place, so a cached handle stays valid -- if the
// read path ever starts swapping the object (or detaching its storage), Vision
// must re-fetch the buffers at handoff time and this test is the tripwire.
func TestVisionReadBuffersIdentityIsStable(t *testing.T) {
	c := NewTLSConn(nil, &Config{}, true)

	_, first := c.VisionReadBuffers()
	if first == nil {
		t.Fatal("VisionReadBuffers reported a nil rawInput")
	}
	if _, raw := c.VisionReadBuffers(); raw != first {
		t.Fatal("VisionReadBuffers reported a different rawInput object before any read")
	}

	// Drive a read through the record-layer helper the real path uses.
	wire := bytes.Repeat([]byte{0x17, 0x03, 0x03, 0x00, 0x04, 'a', 'b', 'c', 'd'}, 4)
	if err := c.readFromUntil(bytes.NewReader(wire), len(wire)); err != nil {
		t.Fatalf("readFromUntil: %v", err)
	}

	_, after := c.VisionReadBuffers()
	if after != first {
		t.Fatal("rawInput object changed across a read: Vision's cached handle would go stale")
	}
	if after.Len() != len(wire) {
		t.Fatalf("rawInput holds %d bytes, want %d", after.Len(), len(wire))
	}

	// Consuming bytes through Next must keep the object and expose the tail.
	if got := after.Next(5); !bytes.Equal(got, wire[:5]) {
		t.Fatalf("Next(5) = % x, want % x", got, wire[:5])
	}
	if _, again := c.VisionReadBuffers(); again != first {
		t.Fatal("rawInput object changed after Next")
	}

	// A second read that needs more than is buffered appends into the same
	// object instead of replacing it.
	more := []byte{0x17, 0x03, 0x03, 0x00, 0x01, 'z'}
	buffered := after.Len()
	if err := c.readFromUntil(bytes.NewReader(more), buffered+len(more)); err != nil {
		t.Fatalf("second readFromUntil: %v", err)
	}
	_, grown := c.VisionReadBuffers()
	if grown != first {
		t.Fatal("rawInput object changed across a second read")
	}
	if got, want := grown.Len(), buffered+len(more); got != want {
		t.Fatalf("rawInput holds %d bytes after appending, want %d", got, want)
	}
}

// TestVisionReadBuffersInputFieldIsStable covers the other half of the handoff:
// Vision caches the address of the application-data reader, so the field must
// not move either (it is returned by address, as the interface value Vision
// stores is *bytes.Reader).
func TestVisionReadBuffersInputFieldIsStable(t *testing.T) {
	c := NewTLSConn(nil, &Config{}, true)
	input1, _ := c.VisionReadBuffers()
	input2, _ := c.VisionReadBuffers()
	if input1 != input2 {
		t.Fatal("VisionReadBuffers reported a different input reader")
	}
	payload := []byte("application data")
	input1.Reset(payload)
	got := make([]byte, len(payload))
	if n, err := input1.Read(got); n != len(payload) || (err != nil && err != io.EOF) {
		t.Fatalf("reading through the reported input reader = %d, %v", n, err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("input reader returned %q, want %q", got, payload)
	}
}
