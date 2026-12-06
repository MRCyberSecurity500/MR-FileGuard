package tray

import (
	"encoding/binary"
	"testing"
)

func TestEmbeddedShieldICOFormat(t *testing.T) {
	icon := ShieldIconICO()
	if len(icon) < 6+4*16 {
		t.Fatalf("embedded app.ico too short: %d bytes", len(icon))
	}

	if binary.LittleEndian.Uint16(icon[0:2]) != 0 || binary.LittleEndian.Uint16(icon[2:4]) != 1 {
		t.Fatalf("invalid ICONDIR header")
	}
	count := int(binary.LittleEndian.Uint16(icon[4:6]))
	if count != 4 {
		t.Fatalf("expected 4 icon sizes (16, 32, 48, 256), got %d", count)
	}

	expectedWidths := []byte{16, 32, 48, 0} // 0 denotes 256 in ICONDIRENTRY
	for i := 0; i < count; i++ {
		entry := icon[6+i*16 : 6+(i+1)*16]
		if entry[0] != expectedWidths[i] || entry[1] != expectedWidths[i] {
			t.Fatalf("entry %d: expected dimension %d, got %dx%d", i, expectedWidths[i], entry[0], entry[1])
		}
		bytesInRes := int(binary.LittleEndian.Uint32(entry[8:12]))
		offset := int(binary.LittleEndian.Uint32(entry[12:16]))
		if bytesInRes <= 0 || offset < 6+count*16 || offset+bytesInRes > len(icon) {
			t.Fatalf("entry %d: invalid bounds offset=%d size=%d total=%d", i, offset, bytesInRes, len(icon))
		}
	}
}
