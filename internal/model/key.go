package model

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
)

// decryptKey returns keyPEM with an encrypted key decrypted by the first
// of passwords that opens it, as OpenSSL does for nginx
// ssl_password_file: PKCS#8 with PBES2 (PBKDF2 and AES or 3DES in CBC
// mode) or the traditional "Proc-Type: 4,ENCRYPTED" PEM. A key that is
// not encrypted comes back as it is.
func decryptKey(keyPEM []byte, passwords []string) ([]byte, error) {
	var out []byte
	rest := keyPEM
	for {
		b, r := pem.Decode(rest)
		if b == nil {
			break
		}
		rest = r
		encrypted := b.Type == "ENCRYPTED PRIVATE KEY" || b.Headers["Proc-Type"] == "4,ENCRYPTED"
		if !encrypted {
			out = append(out, pem.EncodeToMemory(b)...)
			continue
		}
		if len(passwords) == 0 {
			return nil, errors.New("encrypted; a password is required")
		}
		var der []byte
		var err error
		for _, p := range passwords {
			if b.Type == "ENCRYPTED PRIVATE KEY" {
				der, err = decryptPKCS8(b.Bytes, []byte(p))
			} else {
				//nolint:staticcheck // The legacy format nginx keys still use.
				der, err = x509.DecryptPEMBlock(b, []byte(p))
			}
			if err == nil {
				break
			}
		}
		if err != nil {
			return nil, fmt.Errorf("no password opens it: %w", err)
		}
		typ := b.Type
		if typ == "ENCRYPTED PRIVATE KEY" {
			typ = "PRIVATE KEY"
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})...)
	}
	if out == nil {
		return keyPEM, nil
	}
	return out, nil
}

var (
	oidPBES2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	oidAES128CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oid3DESCBC    = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
)

type algorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type encryptedKeyInfo struct {
	Algorithm algorithm
	Data      []byte
}

type pbes2Params struct {
	KDF    algorithm
	Scheme algorithm
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int       `asn1:"optional"`
	PRF        algorithm `asn1:"optional"`
}

// decryptPKCS8 opens a PKCS#8 EncryptedPrivateKeyInfo with password.
func decryptPKCS8(der, password []byte) ([]byte, error) {
	var info encryptedKeyInfo
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return nil, err
	}
	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil, fmt.Errorf("unsupported encryption %v", info.Algorithm.Algorithm)
	}
	var p pbes2Params
	if _, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &p); err != nil {
		return nil, err
	}
	if !p.KDF.Algorithm.Equal(oidPBKDF2) {
		return nil, fmt.Errorf("unsupported key derivation %v", p.KDF.Algorithm)
	}
	var kdf pbkdf2Params
	if _, err := asn1.Unmarshal(p.KDF.Parameters.FullBytes, &kdf); err != nil {
		return nil, err
	}
	var prf func() hash.Hash
	switch {
	case kdf.PRF.Algorithm == nil || kdf.PRF.Algorithm.Equal(oidHMACSHA1):
		prf = sha1.New
	case kdf.PRF.Algorithm.Equal(oidHMACSHA256):
		prf = sha256.New
	case kdf.PRF.Algorithm.Equal(oidHMACSHA512):
		prf = sha512.New
	default:
		return nil, fmt.Errorf("unsupported PRF %v", kdf.PRF.Algorithm)
	}
	var keyLen int
	var block func([]byte) (cipher.Block, error)
	switch s := p.Scheme.Algorithm; {
	case s.Equal(oidAES128CBC):
		keyLen, block = 16, aes.NewCipher
	case s.Equal(oidAES192CBC):
		keyLen, block = 24, aes.NewCipher
	case s.Equal(oidAES256CBC):
		keyLen, block = 32, aes.NewCipher
	case s.Equal(oid3DESCBC):
		keyLen, block = 24, des.NewTripleDESCipher
	default:
		return nil, fmt.Errorf("unsupported cipher %v", s)
	}
	var iv []byte
	if _, err := asn1.Unmarshal(p.Scheme.Parameters.FullBytes, &iv); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(prf, string(password), kdf.Salt, kdf.Iterations, keyLen)
	if err != nil {
		return nil, err
	}
	c, err := block(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != c.BlockSize() || len(info.Data) == 0 || len(info.Data)%c.BlockSize() != 0 {
		return nil, errors.New("malformed encrypted key")
	}
	out := make([]byte, len(info.Data))
	cipher.NewCBCDecrypter(c, iv).CryptBlocks(out, info.Data)
	// PKCS#7 padding; a wrong password almost always breaks it.
	n := int(out[len(out)-1])
	if n == 0 || n > c.BlockSize() {
		return nil, errors.New("wrong password")
	}
	for _, b := range out[len(out)-n:] {
		if int(b) != n {
			return nil, errors.New("wrong password")
		}
	}
	out = out[:len(out)-n]
	if _, err := x509.ParsePKCS8PrivateKey(out); err != nil {
		return nil, errors.New("wrong password")
	}
	return out, nil
}
