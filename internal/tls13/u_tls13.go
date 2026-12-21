package tls13

import (
	"bytes"
	"crypto"
)

func NewEarlySecretFromSecret(hash crypto.Hash, secret []byte) *EarlySecret {
	return &EarlySecret{
		secret: secret,
		hash:   hash,
	}
}

func (s *EarlySecret) Secret() []byte {
	if s == nil {
		return nil
	}
	if s.derived != nil {
		return bytes.Clone(s.secret)
	}
	return s.secret
}

func NewMasterSecretFromSecret(hash crypto.Hash, secret []byte) *MasterSecret {
	return &MasterSecret{
		secret: secret,
		hash:   hash,
	}
}

func (s *MasterSecret) Secret() []byte {
	if s != nil {
		return s.secret
	}
	return nil
}
