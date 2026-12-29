package tests

import (
	"testing"
	"time"

	"linkon-client/internal/tunnel"
)

func TestParseUAPIStats(t *testing.T) {
	raw := `private_key=0000
listen_port=51820
public_key=aaaa
rx_bytes=2048
tx_bytes=4096
last_handshake_time_sec=1700000000
public_key=bbbb
rx_bytes=1024
tx_bytes=512
last_handshake_time_sec=1700000500
`
	rx, tx, hs := tunnel.ParseUAPIStats(raw)
	if rx != 3072 {
		t.Errorf("rx = %d, want 3072", rx)
	}
	if tx != 4608 {
		t.Errorf("tx = %d, want 4608", tx)
	}
	if !hs.Equal(time.Unix(1700000500, 0)) {
		t.Errorf("handshake = %v, want %v", hs, time.Unix(1700000500, 0))
	}
}

func TestFormatBytes(t *testing.T) {
	cases := []struct {
		in   uint64
		want string
	}{
		{0, "0 B"},
		{512, "512 B"},
		{1024, "1.0 KB"},
		{1536, "1.5 KB"},
		{1048576, "1.0 MB"},
	}
	for _, tc := range cases {
		if got := tunnel.FormatBytes(tc.in); got != tc.want {
			t.Errorf("FormatBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIsHandshakeFresh(t *testing.T) {
	now := time.Now()
	maxAge := 180 * time.Second

	if tunnel.IsHandshakeFresh(time.Time{}, now, maxAge) {
		t.Errorf("zero handshake must not be fresh")
	}
	if !tunnel.IsHandshakeFresh(now.Add(-30*time.Second), now, maxAge) {
		t.Errorf("30s old handshake should be fresh")
	}
	if !tunnel.IsHandshakeFresh(now.Add(-180*time.Second), now, maxAge) {
		t.Errorf("exactly 180s old handshake should still be fresh")
	}
	if tunnel.IsHandshakeFresh(now.Add(-181*time.Second), now, maxAge) {
		t.Errorf("181s old handshake should be stale")
	}
}
