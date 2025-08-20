/**
 * JavaScript cryptographic example for testing AlgoAudit
 * This file contains various crypto operations that should be flagged
 */

const crypto = require('crypto');

// Insecure hash functions
function insecureHashExamples() {
    // MD5 - should be flagged as forbidden
    const md5Hash = crypto.createHash('md5').update('test data').digest('hex');
    console.log(`MD5: ${md5Hash}`);
    
    // SHA1 - should be flagged as deprecated
    const sha1Hash = crypto.createHash('sha1').update('test data').digest('hex');
    console.log(`SHA1: ${sha1Hash}`);
    
    // SHA256 - should be allowed
    const sha256Hash = crypto.createHash('sha256').update('test data').digest('hex');
    console.log(`SHA256: ${sha256Hash}`);
}

// Insecure cipher usage
function insecureCipherExamples() {
    const key = Buffer.from('1234567890123456'); // 16 bytes
    const data = 'test data for encryption';
    
    // DES - should be flagged as forbidden (if supported)
    try {
        const desCipher = crypto.createCipher('des', 'secret');
        let desEncrypted = desCipher.update(data, 'utf8', 'hex');
        desEncrypted += desCipher.final('hex');
        console.log(`DES: ${desEncrypted}`);
    } catch (e) {
        console.log('DES not supported in this Node.js version');
    }
    
    // RC4 - should be flagged as forbidden (if supported)
    try {
        const rc4Cipher = crypto.createCipher('rc4', 'secret');
        let rc4Encrypted = rc4Cipher.update(data, 'utf8', 'hex');
        rc4Encrypted += rc4Cipher.final('hex');
        console.log(`RC4: ${rc4Encrypted}`);
    } catch (e) {
        console.log('RC4 not supported in this Node.js version');
    }
    
    // AES with ECB mode - insecure mode
    const iv = Buffer.alloc(16, 0); // Zero IV for demonstration
    const aesCipher = crypto.createCipheriv('aes-128-ecb', key, null);
    let aesEncrypted = aesCipher.update(data, 'utf8', 'hex');
    aesEncrypted += aesCipher.final('hex');
    console.log(`AES-ECB: ${aesEncrypted}`);
}

// Weak random number generation
function weakRandomExamples() {
    // Math.random() - should be flagged as cryptographically weak
    const weakRandom = Math.random();
    console.log(`Weak random: ${weakRandom}`);
    
    // crypto.randomBytes() - should be allowed
    const secureRandom = crypto.randomBytes(16);
    console.log(`Secure random: ${secureRandom.toString('hex')}`);
}

// HMAC examples
function hmacExamples() {
    const secret = 'secret-key';
    const message = 'test message';
    
    // HMAC with MD5 - should be flagged
    const hmacMd5 = crypto.createHmac('md5', secret).update(message).digest('hex');
    console.log(`HMAC-MD5: ${hmacMd5}`);
    
    // HMAC with SHA1 - should be flagged as deprecated
    const hmacSha1 = crypto.createHmac('sha1', secret).update(message).digest('hex');
    console.log(`HMAC-SHA1: ${hmacSha1}`);
    
    // HMAC with SHA256 - should be allowed
    const hmacSha256 = crypto.createHmac('sha256', secret).update(message).digest('hex');
    console.log(`HMAC-SHA256: ${hmacSha256}`);
}

// JWT with weak algorithms (if using jsonwebtoken library)
function jwtWeakAlgorithms() {
    // This would require 'jsonwebtoken' npm package
    // const jwt = require('jsonwebtoken');
    
    // JWT with none algorithm - should be flagged
    // const noneToken = jwt.sign({ user: 'test' }, '', { algorithm: 'none' });
    
    // JWT with HS256 but weak secret - should be flagged
    // const weakToken = jwt.sign({ user: 'test' }, '123', { algorithm: 'HS256' });
    
    console.log('JWT examples would require jsonwebtoken library');
}

// Main execution
console.log('Testing JavaScript crypto patterns');
insecureHashExamples();
insecureCipherExamples();
weakRandomExamples();
hmacExamples();
jwtWeakAlgorithms();
