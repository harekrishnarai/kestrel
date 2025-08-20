package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/aes"
	"crypto/des"
	"crypto/rc4"
	"fmt"
	"io"
)

// Example program demonstrating various cryptographic algorithms
// This file is used for testing the AlgoAudit scanner

func main() {
	fmt.Println("Crypto Algorithm Examples")
	
	// MD5 - Should be flagged as forbidden
	hashMD5()
	
	// SHA1 - Should be flagged as deprecated
	hashSHA1()
	
	// DES - Should be flagged as forbidden
	encryptDES()
	
	// RC4 - Should be flagged as forbidden
	encryptRC4()
	
	// AES - Should be allowed
	encryptAES()
}

func hashMD5() {
	h := md5.New()
	io.WriteString(h, "test data")
	fmt.Printf("MD5: %x\n", h.Sum(nil))
}

func hashSHA1() {
	h := sha1.New()
	io.WriteString(h, "test data")
	fmt.Printf("SHA1: %x\n", h.Sum(nil))
}

func encryptDES() {
	key := []byte("12345678") // 8 bytes for DES
	block, err := des.NewCipher(key)
	if err != nil {
		panic(err)
	}
	fmt.Printf("DES block size: %d\n", block.BlockSize())
}

func encryptRC4() {
	key := []byte("secret")
	cipher, err := rc4.NewCipher(key)
	if err != nil {
		panic(err)
	}
	
	src := []byte("plaintext")
	dst := make([]byte, len(src))
	cipher.XORKeyStream(dst, src)
	fmt.Printf("RC4 encrypted: %x\n", dst)
}

func encryptAES() {
	key := []byte("1234567890123456") // 16 bytes for AES-128
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	fmt.Printf("AES block size: %d\n", block.BlockSize())
}
