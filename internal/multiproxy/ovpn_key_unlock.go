package multiproxy

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Strip transient import-only secrets before the normal document parser sees
// the wrapper. Raw/native profiles and non-OpenVPN import wrappers are unchanged.
func prepareOVPNKeyImport(s string) (string, string, error) {
	if len(s) > maxInput || !strings.HasPrefix(s, "{") {
		return s, "", nil
	}
	var wrapper map[string]json.RawMessage
	if json.Unmarshal([]byte(s), &wrapper) != nil {
		return s, "", nil
	}
	var format string
	if json.Unmarshal(wrapper["splitix_format"], &format) != nil || format != "openvpn" {
		return s, "", nil
	}
	raw, hasPass := wrapper["key_passphrase"]
	consent, hasConsent := wrapper["key_unlock_consent"]
	if !hasPass && !hasConsent {
		return s, "", nil
	}
	var secret string
	if hasPass && json.Unmarshal(raw, &secret) != nil {
		return "", "", errors.New("invalid private key passphrase")
	}
	if secret != "" {
		var approved bool
		if !hasConsent || json.Unmarshal(consent, &approved) != nil || !approved {
			return "", "", errors.New("confirm local storage of the unlocked OpenVPN private key")
		}
		if err := validateOVPNKeyPassphrase(secret); err != nil {
			return "", "", err
		}
	}
	delete(wrapper, "key_passphrase")
	delete(wrapper, "key_unlock_consent")
	clean, err := json.Marshal(wrapper)
	if err != nil {
		return "", "", errors.New("cannot prepare OpenVPN import")
	}
	return string(clean), secret, nil
}

func validateOVPNKeyPassphrase(pass string) error {
	if pass == "" {
		return errors.New("encrypted private key: enter the Private key passphrase in the import dialog (not the VPN login password)")
	}
	// OpenSSL's fd password source is line-oriented and bounded. Reject rather
	// than silently truncate a password, or interpret a second line.
	if len(pass) > 1023 || strings.ContainsAny(pass, "\x00\r\n") {
		return errors.New("private key passphrase must be at most 1023 bytes without NUL or line breaks")
	}
	return nil
}

func encryptedOVPNKey(b *pem.Block) bool {
	return b.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(strings.ToUpper(b.Headers["Proc-Type"]), "ENCRYPTED")
}

// Only process the inline key, never a path supplied in an OVPN. Use the system
// OpenSSL executable without a shell. Plaintext key is returned in memory and
// becomes the ordinary local client_key field. Never print OpenSSL's errors or
// output (which could contain private material); the original file is unchanged.
func unlockOVPNKey(block *pem.Block, pass string) (*pem.Block, error) {
	if err := validateOVPNKeyPassphrase(pass); err != nil {
		return nil, err
	}
	switch block.Type {
	case "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
	default:
		return nil, errors.New("unsupported encrypted private key PEM type")
	}
	if len(block.Bytes) == 0 || len(block.Bytes) > 256*1024 {
		return nil, errors.New("invalid encrypted private key size")
	}
	if info, err := os.Stat("/usr/bin/openssl"); err != nil || !info.Mode().IsRegular() || info.Mode()&0111 == 0 {
		return nil, errors.New("OpenSSL is required to unlock this private key (install the openssl package)")
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, errors.New("cannot create private key passphrase pipe")
	}
	defer r.Close()
	// At most 1024 bytes, below the minimum Linux pipe capacity. Write before
	// starting the process so there is no writer goroutine to leak or block.
	_, err = io.WriteString(w, pass+"\n")
	closeErr := w.Close()
	if err != nil || closeErr != nil {
		return nil, errors.New("cannot deliver private key passphrase")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/openssl", "pkey", "-inform", "PEM", "-outform", "PEM", "-passin", "fd:3")
	cmd.Stdin = bytes.NewReader(pem.EncodeToMemory(block))
	cmd.ExtraFiles = []*os.File{r}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	cmd.Stderr = io.Discard
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, errors.New("private key unlock timed out")
	}
	if err != nil {
		return nil, errors.New("cannot unlock OpenVPN private key: check the key passphrase or encrypted key format")
	}
	defer clear(out)
	result, rest := pem.Decode(out)
	if result == nil || len(bytes.TrimSpace(rest)) != 0 || encryptedOVPNKey(result) {
		return nil, errors.New("OpenSSL did not return an unlocked private key")
	}
	var key any
	switch result.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(result.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(result.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(result.Bytes)
	default:
		return nil, errors.New("unsupported unlocked private key format")
	}
	if err != nil || key == nil {
		return nil, errors.New("unlocked private key is invalid")
	}
	return result, nil
}
