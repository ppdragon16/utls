package cryptobyte

import (
	"strings"
	"testing"
)

func TestFixedBuilderAddLengthPrefixedBounds(t *testing.T) {
	backing := make([]byte, 0, 1)
	b := NewFixedBuilder(backing)

	called := false
	b.AddUint16LengthPrefixed(func(child *Builder) {
		called = true
		child.AddUint8(0x42)
	})
	if called {
		t.Fatal("continuation ran despite fixed-size buffer overflow on length prefix")
	}
	if _, err := b.Bytes(); err == nil || !strings.Contains(err.Error(), "exceeding its fixed-size buffer") {
		t.Fatalf("Bytes() err = %v, want fixed-size buffer error", err)
	}
}

func TestAddLengthPrefixedRejectsPendingChild(t *testing.T) {
	var b Builder
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("expected panic when calling AddUint16LengthPrefixed on parent with pending child")
		}
	}()
	b.AddUint8LengthPrefixed(func(child *Builder) {
		b.AddUint16LengthPrefixed(func(nested *Builder) {
			nested.AddUint8(1)
		})
	})
}
