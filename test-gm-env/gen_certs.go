package main

import (
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/tjfoc/gmsm/sm2"
	"github.com/tjfoc/gmsm/x509"
	"crypto/x509/pkix"
)

func main() {
	baseDir := "test-gm-env/certs"
	if err := os.MkdirAll(baseDir, 0755); err != nil {
		panic(err)
	}

	// 1. Generate CA
	fmt.Println("Generating CA key and certificate...")
	caPriv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1000),
		Subject: pkix.Name{
			CommonName:   "Vault GM CA",
			Organization: []string{"HashiCorp (Test)"},
			Country:      []string{"CN"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	caBytes, err := x509.CreateCertificate(caTemplate, caTemplate, &caPriv.PublicKey, caPriv)
	if err != nil {
		panic(err)
	}

	writePem(filepath.Join(baseDir, "ca.pem"), "CERTIFICATE", caBytes)
	
	caPrivBytes, err := x509.MarshalSm2PrivateKey(caPriv, nil) 
	if err != nil {
		panic(err)
	}
	writePem(filepath.Join(baseDir, "ca.key"), "EC PRIVATE KEY", caPrivBytes)


	// 2. Generate Server Cert
	fmt.Println("Generating Server key and certificate...")
	serverPriv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject: pkix.Name{
			CommonName:   "localhost",
			Organization: []string{"HashiCorp (Test)"},
			Country:      []string{"CN"},
		},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, // Important for TLS
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("0.0.0.0")},
		DNSNames:     []string{"localhost"},
	}

	serverBytes, err := x509.CreateCertificate(serverTemplate, caTemplate, &serverPriv.PublicKey, caPriv)
	if err != nil {
		panic(err)
	}

	writePem(filepath.Join(baseDir, "server.pem"), "CERTIFICATE", serverBytes)
	
	serverPrivBytes, err := x509.MarshalSm2PrivateKey(serverPriv, nil)
	if err != nil {
		panic(err)
	}
	writePem(filepath.Join(baseDir, "server.key"), "EC PRIVATE KEY", serverPrivBytes)

	fmt.Println("Certificates generated successfully in", baseDir)
}

func writePem(filename, typeStr string, bytes []byte) {
	out, err := os.Create(filename)
	if err != nil {
		panic(err)
	}
	defer out.Close()

	err = pem.Encode(out, &pem.Block{Type: typeStr, Bytes: bytes})
	if err != nil {
		panic(err)
	}
}
