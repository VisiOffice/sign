package seal

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/digitorus/pkcs7"
)

var (
	oidESS                = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidSignatureTimestamp = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
	oidTSTInfo            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
)

type issuerSerial struct {
	Names  []asn1.RawValue
	Serial *big.Int
}

type essID struct {
	Algorithm pkix.AlgorithmIdentifier `asn1:"optional"`
	Hash      []byte
	Issuer    issuerSerial `asn1:"optional"`
}

type signingCertificateV2 struct{ Certs []essID }

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

func attr(oid asn1.ObjectIdentifier, der []byte) attribute {
	return attribute{oid, []asn1.RawValue{{FullBytes: der}}}
}

type contentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type signerInfo struct {
	Version int
	SID     struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}
	Digest        pkix.AlgorithmIdentifier
	SignedAttrs   asn1.RawValue
	Algorithm     pkix.AlgorithmIdentifier
	Signature     []byte
	UnsignedAttrs []attribute `asn1:"optional,set,tag:1"`
}

type signedData struct {
	Version int
	Digests []pkix.AlgorithmIdentifier `asn1:"set"`
	Content contentInfo
	Certs   []asn1.RawValue `asn1:"set,tag:0"`
	Signers []signerInfo    `asn1:"set"`
}

// CMS signs the DER SET OF attributes (universal tag), then stores those
// same bytes with the implicit [0] tag. Only the ByteRange digest is needed.
func signDigest(key crypto.Signer, path []*x509.Certificate, digest []byte) (*signedData, error) {
	leaf := path[0]
	hash := sha256.Sum256(leaf.Raw)
	ess, err := asn1.Marshal(signingCertificateV2{[]essID{{
		Hash:   hash[:],
		Issuer: issuerSerial{[]asn1.RawValue{{Class: 2, Tag: 4, IsCompound: true, Bytes: leaf.RawIssuer}}, leaf.SerialNumber},
	}}})
	if err != nil {
		return nil, fmt.Errorf("encoding signing certificate: %w", err)
	}
	dataType, err := asn1.Marshal(pkcs7.OIDData)
	if err != nil {
		return nil, err
	}
	md, err := asn1.Marshal(digest)
	if err != nil {
		return nil, err
	}
	attrs, err := asn1.MarshalWithParams([]attribute{
		attr(pkcs7.OIDAttributeContentType, dataType), attr(pkcs7.OIDAttributeMessageDigest, md), attr(oidESS, ess),
	}, "set")
	if err != nil {
		return nil, fmt.Errorf("encoding signed attributes: %w", err)
	}
	sha := pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSHA256}
	si := signerInfo{Version: 1, Digest: sha}
	si.SID.Issuer, si.SID.Serial = asn1.RawValue{FullBytes: leaf.RawIssuer}, leaf.SerialNumber
	var alg x509.SignatureAlgorithm
	switch leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		si.Algorithm = pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmRSA, Parameters: asn1.NullRawValue}
		alg = x509.SHA256WithRSA
	case *ecdsa.PublicKey:
		si.Algorithm = pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmECDSASHA256}
		alg = x509.ECDSAWithSHA256
	default:
		return nil, errors.New("seal requires an RSA or ECDSA key")
	}
	toSign := sha256.Sum256(attrs)
	si.Signature, err = key.Sign(rand.Reader, toSign[:], crypto.SHA256)
	if err != nil {
		// An external signer error may contain credentials or key material.
		return nil, errors.New("signing CMS attributes")
	}
	if err := leaf.CheckSignature(alg, attrs, si.Signature); err != nil {
		return nil, errors.New("signer returned an invalid signature")
	}
	attrs[0] = 0xa0
	si.SignedAttrs = asn1.RawValue{FullBytes: attrs}
	sd := &signedData{Version: 1, Digests: []pkix.AlgorithmIdentifier{sha}, Content: contentInfo{Type: pkcs7.OIDData}, Signers: []signerInfo{si}}
	for _, cert := range path {
		sd.Certs = append(sd.Certs, asn1.RawValue{FullBytes: cert.Raw})
	}
	return sd, nil
}

func (sd *signedData) encode() ([]byte, error) {
	der, err := asn1.Marshal(*sd)
	if err != nil {
		return nil, fmt.Errorf("encoding CMS SignedData: %w", err)
	}
	return asn1.Marshal(contentInfo{pkcs7.OIDSignedData, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: der}})
}
