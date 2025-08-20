/**
 * Java cryptographic example for testing AlgoAudit
 * This file contains various crypto operations that should be flagged
 */

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.util.Random;

public class CryptoExample {
    
    public static void main(String[] args) {
        System.out.println("Testing Java crypto patterns");
        
        try {
            insecureHashExamples();
            insecureCipherExamples();
            weakRandomExamples();
            hmacExamples();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
    
    // Insecure hash functions
    public static void insecureHashExamples() throws NoSuchAlgorithmException {
        String data = "test data";
        
        // MD5 - should be flagged as forbidden
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] md5Hash = md5.digest(data.getBytes());
        System.out.println("MD5: " + bytesToHex(md5Hash));
        
        // SHA1 - should be flagged as deprecated
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        byte[] sha1Hash = sha1.digest(data.getBytes());
        System.out.println("SHA1: " + bytesToHex(sha1Hash));
        
        // SHA256 - should be allowed
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] sha256Hash = sha256.digest(data.getBytes());
        System.out.println("SHA256: " + bytesToHex(sha256Hash));
    }
    
    // Insecure cipher usage
    public static void insecureCipherExamples() throws Exception {
        String data = "test data for encryption";
        
        // DES - should be flagged as forbidden
        try {
            KeyGenerator desKeyGen = KeyGenerator.getInstance("DES");
            SecretKey desKey = desKeyGen.generateKey();
            
            Cipher desCipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
            desCipher.init(Cipher.ENCRYPT_MODE, desKey);
            byte[] desEncrypted = desCipher.doFinal(data.getBytes());
            System.out.println("DES: " + bytesToHex(desEncrypted));
        } catch (NoSuchAlgorithmException e) {
            System.out.println("DES not available");
        }
        
        // 3DES - should be flagged as deprecated
        try {
            KeyGenerator tripleDesKeyGen = KeyGenerator.getInstance("DESede");
            SecretKey tripleDesKey = tripleDesKeyGen.generateKey();
            
            Cipher tripleDesCipher = Cipher.getInstance("DESede/ECB/PKCS5Padding");
            tripleDesCipher.init(Cipher.ENCRYPT_MODE, tripleDesKey);
            byte[] tripleDesEncrypted = tripleDesCipher.doFinal(data.getBytes());
            System.out.println("3DES: " + bytesToHex(tripleDesEncrypted));
        } catch (NoSuchAlgorithmException e) {
            System.out.println("3DES not available");
        }
        
        // AES with ECB mode - insecure mode usage
        KeyGenerator aesKeyGen = KeyGenerator.getInstance("AES");
        aesKeyGen.init(128);
        SecretKey aesKey = aesKeyGen.generateKey();
        
        Cipher aesEcbCipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        aesEcbCipher.init(Cipher.ENCRYPT_MODE, aesKey);
        byte[] aesEcbEncrypted = aesEcbCipher.doFinal(data.getBytes());
        System.out.println("AES-ECB: " + bytesToHex(aesEcbEncrypted));
    }
    
    // Weak random number generation
    public static void weakRandomExamples() {
        // java.util.Random - should be flagged as cryptographically weak
        Random weakRandom = new Random();
        int weakValue = weakRandom.nextInt();
        System.out.println("Weak random: " + weakValue);
        
        // Math.random() - should be flagged as cryptographically weak
        double mathRandom = Math.random();
        System.out.println("Math.random: " + mathRandom);
        
        // SecureRandom - should be allowed
        SecureRandom secureRandom = new SecureRandom();
        int secureValue = secureRandom.nextInt();
        System.out.println("Secure random: " + secureValue);
    }
    
    // HMAC examples
    public static void hmacExamples() throws Exception {
        String data = "test message";
        String secret = "secret-key";
        
        // HMAC with MD5 - should be flagged
        SecretKeySpec md5Key = new SecretKeySpec(secret.getBytes(), "HmacMD5");
        Mac hmacMd5 = Mac.getInstance("HmacMD5");
        hmacMd5.init(md5Key);
        byte[] hmacMd5Hash = hmacMd5.doFinal(data.getBytes());
        System.out.println("HMAC-MD5: " + bytesToHex(hmacMd5Hash));
        
        // HMAC with SHA1 - should be flagged as deprecated
        SecretKeySpec sha1Key = new SecretKeySpec(secret.getBytes(), "HmacSHA1");
        Mac hmacSha1 = Mac.getInstance("HmacSHA1");
        hmacSha1.init(sha1Key);
        byte[] hmacSha1Hash = hmacSha1.doFinal(data.getBytes());
        System.out.println("HMAC-SHA1: " + bytesToHex(hmacSha1Hash));
        
        // HMAC with SHA256 - should be allowed
        SecretKeySpec sha256Key = new SecretKeySpec(secret.getBytes(), "HmacSHA256");
        Mac hmacSha256 = Mac.getInstance("HmacSHA256");
        hmacSha256.init(sha256Key);
        byte[] hmacSha256Hash = hmacSha256.doFinal(data.getBytes());
        System.out.println("HMAC-SHA256: " + bytesToHex(hmacSha256Hash));
    }
    
    // Utility method to convert bytes to hex string
    private static String bytesToHex(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte b : bytes) {
            result.append(String.format("%02x", b));
        }
        return result.toString();
    }
}
