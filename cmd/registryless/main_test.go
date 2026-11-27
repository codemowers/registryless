package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
)

func TestByteQuantity(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  int64
	}{
		{"10Mi", 10485760}, {"10M", 10000000}, {"10485760", 10485760}, {"1.048576e+07", 10485760}, {"1.5Mi", 1572864},
	} {
		t.Run(tc.input, func(t *testing.T) {
			t.Setenv("RATE", tc.input)
			got, err := byteQuantity("RATE", "10Mi")
			if err != nil || got != tc.want {
				t.Fatalf("got %d, %v; want %d", got, err, tc.want)
			}
		})
	}
	for _, input := range []string{"0", "-10Mi", "garbage", ""} {
		t.Run("invalid-"+input, func(t *testing.T) {
			t.Setenv("RATE", input)
			if _, err := byteQuantity("RATE", "10Mi"); err == nil {
				t.Fatal("accepted invalid rate")
			}
		})
	}
}

func TestRequireTrustRoots(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	populated := x509.NewCertPool()
	populated.AddCert(cert)
	if err := requireTrustRoots(populated, nil); err != nil {
		t.Fatalf("populated pool: %v", err)
	}
	if err := requireTrustRoots(x509.NewCertPool(), nil); err == nil {
		t.Fatal("empty pool accepted")
	}
	if err := requireTrustRoots(nil, errors.New("unreadable")); err == nil {
		t.Fatal("load error accepted")
	}
}
