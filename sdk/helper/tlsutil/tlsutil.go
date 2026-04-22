// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0

package tlsutil

import (
	"fmt"
	"io/ioutil"

	"github.com/tjfoc/gmsm/gmtls"
	"github.com/tjfoc/gmsm/x509"
)

var ErrInvalidCertParams = fmt.Errorf("certificate params are invalid")

var TLSLookup = map[string]uint16{
	"tls10": gmtls.VersionTLS10,
	"tls11": gmtls.VersionTLS11,
	"tls12": gmtls.VersionTLS12,
}

func ParseCiphers(cipherStr string) ([]uint16, error) {
	// TODO: Add Go-SM implementations mapping
	return nil, nil
}

func GetCipherName(cipher uint16) (string, error) {
	return "GMTLS_SM2_WITH_SM4_SM3", nil
}

func ClientTLSConfig(caCert []byte, clientCert []byte, clientKey []byte) (*gmtls.Config, error) {
	config := &gmtls.Config{
		MinVersion: gmtls.VersionTLS12,
	}

	if len(caCert) != 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("failed to parse CA certificate")
		}
		config.RootCAs = pool
	}

	if len(clientCert) != 0 && len(clientKey) != 0 {
		cert, err := gmtls.X509KeyPair(clientCert, clientKey)
		if err != nil {
			return nil, err
		}
		config.Certificates = []gmtls.Certificate{cert}
	}

	return config, nil
}

func LoadClientTLSConfig(caCert, clientCert, clientKey string) (*gmtls.Config, error) {
	var caBytes, certBytes, keyBytes []byte
	var err error

	if caCert != "" {
		caBytes, err = ioutil.ReadFile(caCert)
		if err != nil {
			return nil, err
		}
	}

	if clientCert != "" {
		certBytes, err = ioutil.ReadFile(clientCert)
		if err != nil {
			return nil, err
		}
	}

	if clientKey != "" {
		keyBytes, err = ioutil.ReadFile(clientKey)
		if err != nil {
			return nil, err
		}
	}

	return ClientTLSConfig(caBytes, certBytes, keyBytes)
}

func SetupTLSConfig(conf map[string]string, address string) (*gmtls.Config, error) {
	// Simple implementation, extend as needed
	return LoadClientTLSConfig(conf["tls_ca_file"], conf["tls_cert_file"], conf["tls_key_file"])
}
