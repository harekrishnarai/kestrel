package main

import "testing"

// Smoke tests to ensure example functions compile and run.
func TestCryptoExamples(t *testing.T) {
	hashMD5()
	hashSHA1()
	encryptDES()
	encryptRC4()
	encryptAES()
}
