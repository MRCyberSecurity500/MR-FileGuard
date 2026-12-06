package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

const (
	// KeySize is the AES-256 key length in bytes.
	KeySize = 32
	// NonceSize is the standard AES-GCM nonce length in bytes.
	NonceSize = 12

	fileMagic       = "MRFG"
	formatVersion   = byte(1)
	headerSize      = 4 + 1 + NonceSize // "MRFG" + version + baseNonce
	chunkPlainLimit = 64 * 1024

	cryptProtectUIForbidden = 0x1
)

var (
	// ErrInvalidCiphertext indicates tampered, corrupted, or unrecognized encrypted data.
	ErrInvalidCiphertext = errors.New("invalid or corrupted encrypted payload")
	// ErrVaultClosed indicates the key vault has already been zeroed and closed.
	ErrVaultClosed = errors.New("security vault is closed")

	crypt32DLL               = syscall.NewLazyDLL("crypt32.dll")
	kernel32DLL              = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData     = crypt32DLL.NewProc("CryptProtectData")
	procCryptUnprotectData   = crypt32DLL.NewProc("CryptUnprotectData")
	procLocalFree            = kernel32DLL.NewProc("LocalFree")
	dpapiEntropyDescription  = "MR FileGuard Master Key"
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

// Vault manages the DPAPI-protected AES-256 master key and provides authenticated
// streaming encryption and decryption for shadow and archive files.
type Vault struct {
	mu        sync.RWMutex
	keyPath   string
	masterKey []byte
	closed    bool
}

// NewVault loads the DPAPI-protected master key from keyPath, or generates and persists
// a new 256-bit random master key on first initialization.
func NewVault(keyPath string) (*Vault, error) {
	if keyPath == "" {
		return nil, errors.New("keyPath cannot be empty")
	}

	absPath, err := filepath.Abs(keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve key path %q: %w", keyPath, err)
	}

	parentDir := filepath.Dir(absPath)
	if err := os.MkdirAll(parentDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create key directory %q: %w", parentDir, err)
	}

	rawKey, err := loadOrCreateDPAPIKey(absPath)
	if err != nil {
		return nil, err
	}

	return &Vault{
		keyPath:   absPath,
		masterKey: rawKey,
	}, nil
}

// Close zeroes the master key in memory and marks the vault as closed.
func (v *Vault) Close() {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	ZeroBytes(v.masterKey)
	v.masterKey = nil
	v.closed = true
}

// KeyPath returns the path to the DPAPI-protected master key file.
func (v *Vault) KeyPath() string {
	return v.keyPath
}

// EncryptFile encrypts srcPath into dstPath atomically (0600 permissions) using AES-256-GCM
// with a fresh crypto/rand nonce.
func (v *Vault) EncryptFile(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	return v.EncryptReaderToFile(src, dstPath)
}

// EncryptReaderToFile streams plaintext from r and atomically writes an AES-256-GCM
// encrypted file to dstPath with 0600 permissions.
func (v *Vault) EncryptReaderToFile(r io.Reader, dstPath string) error {
	dstDir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dstDir, 0700); err != nil {
		return fmt.Errorf("failed to create destination directory %q: %w", dstDir, err)
	}

	tmpFile, err := os.CreateTemp(dstDir, "mrfg-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp encrypted file in %q: %w", dstDir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to set 0600 permissions on %q: %w", tmpPath, err)
	}

	if err := v.EncryptStream(r, tmpFile); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to sync encrypted file %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close encrypted file %q: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("failed to finalize encrypted file %q: %w", dstPath, err)
	}
	_ = os.Chmod(dstPath, 0600)
	cleanup = false
	return nil
}

// EncryptFileExclusive creates a new unique dstPath with O_CREATE|O_EXCL and writes
// encrypted contents from r, failing with os.ErrExist if dstPath already exists.
func (v *Vault) EncryptFileExclusive(r io.Reader, dstPath string) error {
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}

	encErr := v.EncryptStream(r, dst)
	syncErr := dst.Sync()
	closeErr := dst.Close()
	if encErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(dstPath)
		return errors.Join(encErr, syncErr, closeErr)
	}
	return nil
}

// DecryptToFile decrypts srcPath and atomically writes the verified plaintext to dstPath.
func (v *Vault) DecryptToFile(srcPath, dstPath string, perm os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	dstDir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dstDir, 0700); err != nil {
		return fmt.Errorf("failed to create target directory %q: %w", dstDir, err)
	}

	tmpFile, err := os.CreateTemp(dstDir, "restore-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp restore file in %q: %w", dstDir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to set permissions on %q: %w", tmpPath, err)
	}

	if err := v.DecryptStream(src, tmpFile); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to sync restored file %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close restored file %q: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("failed to finalize restored file %q: %w", dstPath, err)
	}
	cleanup = false
	return nil
}

// DecryptFileSHA256 decrypts srcPath in memory (without writing plaintext to disk)
// and returns the hex-encoded SHA-256 digest of the verified plaintext.
func (v *Vault) DecryptFileSHA256(srcPath string) (string, error) {
	f, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	hasher := sha256.New()
	if err := v.DecryptStream(f, hasher); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// EncryptStream encrypts plaintext from r to w using AES-256-GCM with a random 12-byte
// nonce per stream and authenticated chunk framing.
func (v *Vault) EncryptStream(r io.Reader, w io.Writer) error {
	gcm, err := v.newAEAD()
	if err != nil {
		return err
	}

	baseNonce := make([]byte, NonceSize)
	if _, err := rand.Read(baseNonce); err != nil {
		return fmt.Errorf("failed to generate random nonce: %w", err)
	}
	defer ZeroBytes(baseNonce)

	var header [headerSize]byte
	copy(header[0:4], fileMagic)
	header[4] = formatVersion
	copy(header[5:headerSize], baseNonce)
	if _, err := w.Write(header[:]); err != nil {
		return fmt.Errorf("failed to write encrypted header: %w", err)
	}

	plainBuf := make([]byte, chunkPlainLimit+1)
	defer ZeroBytes(plainBuf)

	var chunkNonce [NonceSize]byte
	var aad [14]byte
	var frameHeader [5]byte

	var chunkIdx uint64
	for {
		n, readErr := io.ReadFull(r, plainBuf[:chunkPlainLimit])
		isEOF := readErr == io.EOF || readErr == io.ErrUnexpectedEOF
		if readErr != nil && !isEOF {
			return fmt.Errorf("failed to read plaintext input: %w", readErr)
		}

		isFinal := byte(0)
		if isEOF {
			isFinal = 1
		} else {
			// Peek 1 byte so we know if the stream ends right at chunkPlainLimit.
			one, peekErr := r.Read(plainBuf[chunkPlainLimit : chunkPlainLimit+1])
			if peekErr == io.EOF && one == 0 {
				isFinal = 1
			} else if peekErr != nil && peekErr != io.EOF {
				return fmt.Errorf("failed to peek plaintext input: %w", peekErr)
			} else if one == 1 {
				// Leave the peeked byte to be processed as first byte? Handle by writing current chunk
				// and carrying over 1 byte.
				deriveChunkNonce(&chunkNonce, baseNonce, chunkIdx)
				buildChunkAAD(&aad, chunkIdx, 0)
				sealed := gcm.Seal(nil, chunkNonce[:], plainBuf[:n], aad[:])

				frameHeader[0] = 0
				binary.LittleEndian.PutUint32(frameHeader[1:5], uint32(len(sealed)))
				if _, err := w.Write(frameHeader[:]); err != nil {
					return fmt.Errorf("failed to write encrypted frame header: %w", err)
				}
				if _, err := w.Write(sealed); err != nil {
					return fmt.Errorf("failed to write encrypted frame: %w", err)
				}
				chunkIdx++

				// Prepend the 1 peeked byte with next read.
				plainBuf[0] = plainBuf[chunkPlainLimit]
				nextN, nextErr := io.ReadFull(r, plainBuf[1:chunkPlainLimit])
				nextEOF := nextErr == io.EOF || nextErr == io.ErrUnexpectedEOF
				if nextErr != nil && !nextEOF {
					return fmt.Errorf("failed to read remaining plaintext: %w", nextErr)
				}
				n = 1 + nextN
				if nextEOF {
					isFinal = 1
				} else {
					// Next loop handles further chunks; force reader with carried byte?
					// Simplest: write this chunk if n < chunkPlainLimit or wrap r.
					r = io.MultiReader(bytesReader(plainBuf[:n]), r)
					continue
				}
			}
		}

		deriveChunkNonce(&chunkNonce, baseNonce, chunkIdx)
		buildChunkAAD(&aad, chunkIdx, isFinal)
		sealed := gcm.Seal(nil, chunkNonce[:], plainBuf[:n], aad[:])

		frameHeader[0] = isFinal
		binary.LittleEndian.PutUint32(frameHeader[1:5], uint32(len(sealed)))
		if _, err := w.Write(frameHeader[:]); err != nil {
			return fmt.Errorf("failed to write encrypted frame header: %w", err)
		}
		if _, err := w.Write(sealed); err != nil {
			return fmt.Errorf("failed to write encrypted frame: %w", err)
		}

		if isFinal == 1 {
			break
		}
		chunkIdx++
	}

	return nil
}

// DecryptStream reads an AES-256-GCM encrypted stream from r, authenticates every frame,
// and writes verified plaintext to w.
func (v *Vault) DecryptStream(r io.Reader, w io.Writer) error {
	gcm, err := v.newAEAD()
	if err != nil {
		return err
	}

	var header [headerSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidCiphertext, err)
	}
	if string(header[0:4]) != fileMagic || header[4] != formatVersion {
		return fmt.Errorf("%w: invalid header", ErrInvalidCiphertext)
	}
	baseNonce := header[5:headerSize]

	maxCipherChunk := chunkPlainLimit + gcm.Overhead()
	cipherBuf := make([]byte, maxCipherChunk)
	plainBuf := make([]byte, 0, chunkPlainLimit)
	defer ZeroBytes(plainBuf)

	var frameHeader [5]byte
	var chunkNonce [NonceSize]byte
	var aad [14]byte
	var chunkIdx uint64

	for {
		if _, err := io.ReadFull(r, frameHeader[:]); err != nil {
			return fmt.Errorf("%w: truncated stream", ErrInvalidCiphertext)
		}

		isFinal := frameHeader[0]
		if isFinal != 0 && isFinal != 1 {
			return fmt.Errorf("%w: invalid frame flag", ErrInvalidCiphertext)
		}

		sealedLen := int(binary.LittleEndian.Uint32(frameHeader[1:5]))
		if sealedLen < gcm.Overhead() || sealedLen > maxCipherChunk {
			return fmt.Errorf("%w: invalid frame size %d", ErrInvalidCiphertext, sealedLen)
		}

		if _, err := io.ReadFull(r, cipherBuf[:sealedLen]); err != nil {
			return fmt.Errorf("%w: truncated frame payload", ErrInvalidCiphertext)
		}

		deriveChunkNonce(&chunkNonce, baseNonce, chunkIdx)
		buildChunkAAD(&aad, chunkIdx, isFinal)

		opened, err := gcm.Open(plainBuf[:0], chunkNonce[:], cipherBuf[:sealedLen], aad[:])
		if err != nil {
			return fmt.Errorf("%w: authentication failed: %v", ErrInvalidCiphertext, err)
		}
		plainBuf = opened

		if len(opened) > 0 {
			if _, err := w.Write(opened); err != nil {
				return fmt.Errorf("failed to write decrypted output: %w", err)
			}
		}

		if isFinal == 1 {
			// Reject any trailing unauthenticated bytes after the final chunk.
			var extra [1]byte
			if n, err := r.Read(extra[:]); n > 0 || (err != nil && err != io.EOF) {
				return fmt.Errorf("%w: unexpected trailing data", ErrInvalidCiphertext)
			}
			break
		}
		chunkIdx++
	}

	return nil
}

// ProtectWithDPAPI encrypts plaintext bound to the current Windows user account via DPAPI.
func ProtectWithDPAPI(plaintext []byte) ([]byte, error) {
	if runtime.GOOS != "windows" {
		return nil, errors.New("Windows DPAPI is only supported on Windows")
	}

	var inBlob dataBlob
	if len(plaintext) > 0 {
		inBlob.cbData = uint32(len(plaintext))
		inBlob.pbData = &plaintext[0]
	}

	descPtr, err := syscall.UTF16PtrFromString(dpapiEntropyDescription)
	if err != nil {
		return nil, err
	}

	var outBlob dataBlob
	r1, _, callErr := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		uintptr(unsafe.Pointer(descPtr)),
		0,
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %w", callErr)
	}
	defer freeDPAPIBlob(&outBlob, false)

	protected := make([]byte, outBlob.cbData)
	if outBlob.cbData > 0 {
		copy(protected, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	}
	return protected, nil
}

// UnprotectWithDPAPI decrypts DPAPI-protected data using the current Windows user credentials.
func UnprotectWithDPAPI(protected []byte) ([]byte, error) {
	if runtime.GOOS != "windows" {
		return nil, errors.New("Windows DPAPI is only supported on Windows")
	}
	if len(protected) == 0 {
		return nil, errors.New("protected DPAPI payload cannot be empty")
	}

	inBlob := dataBlob{
		cbData: uint32(len(protected)),
		pbData: &protected[0],
	}

	var outBlob dataBlob
	r1, _, callErr := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		0,
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	if r1 == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %w", callErr)
	}
	defer freeDPAPIBlob(&outBlob, true)

	plain := make([]byte, outBlob.cbData)
	if outBlob.cbData > 0 {
		copy(plain, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	}
	return plain, nil
}

// ZeroBytes overwrites every byte in b with zero to reduce key exposure in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

func (v *Vault) newAEAD() (cipher.AEAD, error) {
	v.mu.RLock()
	if v.closed || len(v.masterKey) != KeySize {
		v.mu.RUnlock()
		return nil, ErrVaultClosed
	}
	keyCopy := make([]byte, KeySize)
	copy(keyCopy, v.masterKey)
	v.mu.RUnlock()
	defer ZeroBytes(keyCopy)

	block, err := aes.NewCipher(keyCopy)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES-GCM AEAD: %w", err)
	}
	return gcm, nil
}

func loadOrCreateDPAPIKey(keyPath string) ([]byte, error) {
	data, err := os.ReadFile(keyPath)
	if err == nil {
		rawKey, unprotectErr := UnprotectWithDPAPI(data)
		ZeroBytes(data)
		if unprotectErr != nil {
			return nil, fmt.Errorf("failed to unprotect master key %q: %w", keyPath, unprotectErr)
		}
		if len(rawKey) != KeySize {
			ZeroBytes(rawKey)
			return nil, fmt.Errorf("unexpected master key size %d (expected %d)", len(rawKey), KeySize)
		}
		return rawKey, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to read master key %q: %w", keyPath, err)
	}

	rawKey := make([]byte, KeySize)
	if _, err := rand.Read(rawKey); err != nil {
		return nil, fmt.Errorf("failed to generate random master key: %w", err)
	}

	protected, err := ProtectWithDPAPI(rawKey)
	if err != nil {
		ZeroBytes(rawKey)
		return nil, fmt.Errorf("failed to protect master key with DPAPI: %w", err)
	}

	if err := writeSecretFileAtomic(keyPath, protected); err != nil {
		ZeroBytes(rawKey)
		ZeroBytes(protected)
		return nil, fmt.Errorf("failed to persist DPAPI master key: %w", err)
	}
	ZeroBytes(protected)
	return rawKey, nil
}

func writeSecretFileAtomic(dstPath string, data []byte) error {
	dir := filepath.Dir(dstPath)
	tmpFile, err := os.CreateTemp(dir, "key-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	_ = os.Chmod(dstPath, 0600)
	cleanup = false
	return nil
}

func freeDPAPIBlob(blob *dataBlob, zeroBeforeFree bool) {
	if blob == nil || blob.pbData == nil {
		return
	}
	if zeroBeforeFree && blob.cbData > 0 {
		ZeroBytes(unsafe.Slice(blob.pbData, blob.cbData))
	}
	_, _, _ = procLocalFree.Call(uintptr(unsafe.Pointer(blob.pbData)))
	blob.pbData = nil
	blob.cbData = 0
}

func deriveChunkNonce(dst *[NonceSize]byte, baseNonce []byte, chunkIdx uint64) {
	copy(dst[:], baseNonce)
	var idxBytes [8]byte
	binary.BigEndian.PutUint64(idxBytes[:], chunkIdx)
	for i := 0; i < 8; i++ {
		dst[4+i] ^= idxBytes[i]
	}
}

func buildChunkAAD(dst *[14]byte, chunkIdx uint64, isFinal byte) {
	copy(dst[0:4], fileMagic)
	dst[4] = formatVersion
	binary.BigEndian.PutUint64(dst[5:13], chunkIdx)
	dst[13] = isFinal
}

type sliceReader struct {
	data []byte
	pos  int
}

func bytesReader(b []byte) io.Reader {
	cp := make([]byte, len(b))
	copy(cp, b)
	return &sliceReader{data: cp}
}

func (s *sliceReader) Read(p []byte) (int, error) {
	if s.pos >= len(s.data) {
		return 0, io.EOF
	}
	n := copy(p, s.data[s.pos:])
	s.pos += n
	if s.pos >= len(s.data) {
		return n, io.EOF
	}
	return n, nil
}
