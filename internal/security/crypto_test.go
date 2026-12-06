package security

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"
)

func TestDPAPIDataBlobLayoutOnAMD64(t *testing.T) {
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		t.Skip("windows/amd64 struct layout test")
	}
	if got := unsafe.Sizeof(dataBlob{}); got != 16 {
		t.Fatalf("expected DATA_BLOB size 16 on amd64, got %d", got)
	}
}

func TestDPAPIProtectAndUnprotectRoundTrip(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows DPAPI test")
	}

	secret := []byte("0123456789abcdef0123456789abcdef")
	protected, err := ProtectWithDPAPI(secret)
	if err != nil {
		t.Fatalf("ProtectWithDPAPI failed: %v", err)
	}
	if bytes.Equal(protected, secret) {
		t.Fatal("DPAPI output must not equal plaintext")
	}

	unprotected, err := UnprotectWithDPAPI(protected)
	if err != nil {
		t.Fatalf("UnprotectWithDPAPI failed: %v", err)
	}
	if !bytes.Equal(unprotected, secret) {
		t.Fatalf("DPAPI round-trip mismatch")
	}
}

func TestVaultEncryptDecryptEmptySingleAndMultiChunkAndTamperDetection(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, ".shadow", "master.key")

	vault, err := NewVault(keyPath)
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}
	defer vault.Close()

	// Ensure persisting & reloading the same DPAPI-protected key works across Vault instances.
	vaultReloaded, err := NewVault(keyPath)
	if err != nil {
		t.Fatalf("NewVault reload failed: %v", err)
	}
	defer vaultReloaded.Close()

	largePayload := make([]byte, chunkPlainLimit*2+137)
	if _, err := rand.Read(largePayload); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: []byte{}},
		{name: "small", data: []byte("sensitive sqlite/ini content")},
		{name: "exact_chunk", data: bytes.Repeat([]byte("A"), chunkPlainLimit)},
		{name: "multi_chunk", data: largePayload},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := filepath.Join(tmp, tc.name+".src")
			enc := filepath.Join(tmp, tc.name+".mrfg")
			dec := filepath.Join(tmp, tc.name+".dec")

			if err := os.WriteFile(src, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			if err := vault.EncryptFile(src, enc); err != nil {
				t.Fatalf("EncryptFile failed: %v", err)
			}

			encBytes, err := os.ReadFile(enc)
			if err != nil {
				t.Fatal(err)
			}
			if string(encBytes[:4]) != fileMagic {
				t.Fatalf("expected MRFG header, got %q", string(encBytes[:4]))
			}
			if len(tc.data) > 0 && bytes.Contains(encBytes, tc.data) {
				t.Fatal("plaintext leaked into encrypted file")
			}

			if err := vaultReloaded.DecryptToFile(enc, dec, 0600); err != nil {
				t.Fatalf("DecryptToFile failed: %v", err)
			}
			got, err := os.ReadFile(dec)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("decrypted content mismatch for %s (len %d vs %d)", tc.name, len(got), len(tc.data))
			}
		})
	}

	// Verify unique nonces across two encryptions of identical data.
	var out1, out2 bytes.Buffer
	if err := vault.EncryptStream(bytes.NewReader([]byte("same-data")), &out1); err != nil {
		t.Fatal(err)
	}
	if err := vault.EncryptStream(bytes.NewReader([]byte("same-data")), &out2); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(out1.Bytes(), out2.Bytes()) {
		t.Fatal("expected distinct random nonces and ciphertexts for identical inputs")
	}

	// Verify tampering fails authentication.
	tampered := append([]byte(nil), out1.Bytes()...)
	tampered[len(tampered)-1] ^= 0xFF
	var decOut bytes.Buffer
	err = vault.DecryptStream(bytes.NewReader(tampered), &decOut)
	if !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext on tampered ciphertext, got %v", err)
	}

	// Verify trailing bytes after final frame fail authentication.
	appended := append(append([]byte(nil), out1.Bytes()...), 0x00)
	if err := vault.DecryptStream(bytes.NewReader(appended), &decOut); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("expected ErrInvalidCiphertext on trailing data, got %v", err)
	}
}

func TestZeroBytesAndVaultClose(t *testing.T) {
	buf := []byte{1, 2, 3, 4, 5}
	ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("expected zero at index %d, got %d", i, b)
		}
	}

	tmp := t.TempDir()
	vault, err := NewVault(filepath.Join(tmp, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	vault.Close()

	var out bytes.Buffer
	if err := vault.EncryptStream(bytes.NewReader([]byte("x")), &out); !errors.Is(err, ErrVaultClosed) {
		t.Fatalf("expected ErrVaultClosed after Close, got %v", err)
	}
}
