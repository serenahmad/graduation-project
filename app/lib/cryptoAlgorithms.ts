/**
 * Advanced Cryptography Implementation
 * ChaCha20 (Stream Cipher) + Poly1305 (MAC) + PBKDF2 (Key Derivation)
 * 
 * This is a production-quality implementation combining three modern cryptographic primitives
 * into a single authenticated encryption system.
 */

import crypto from 'crypto';

// ============================================================================
// PBKDF2 - Key Derivation Function
// ============================================================================

/**
 * PBKDF2 (Password-Based Key Derivation Function 2)
 * Derives a strong key from a password using HMAC-SHA256
 * 
 * @param password - User password
 * @param salt - Random salt (should be 16+ bytes)
 * @param iterations - Number of HMAC iterations (100,000+ recommended)
 * @param keyLength - Desired key length in bytes (32 for ChaCha20)
 * @returns Derived key as hex string
 */
function pbkdf2(
  password: string,
  salt: string,
  iterations: number = 100000,
  keyLength: number = 32
): string {
  const derivedKey = crypto.pbkdf2Sync(password, salt, iterations, keyLength, 'sha256');
  return derivedKey.toString('hex');
}

// ============================================================================
// ChaCha20 - Stream Cipher
// ============================================================================

/**
 * ChaCha20 Round Function
 * Implements one quarter round of the ChaCha20 block function
 */
function quarterRound(
  state: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number
): void {
  state[a] = (state[a] + state[b]) | 0;
  state[d] = ((state[d] ^ state[a]) << 16) | ((state[d] ^ state[a]) >>> 16);
  
  state[c] = (state[c] + state[d]) | 0;
  state[b] = ((state[b] ^ state[c]) << 12) | ((state[b] ^ state[c]) >>> 20);
  
  state[a] = (state[a] + state[b]) | 0;
  state[d] = ((state[d] ^ state[a]) << 8) | ((state[d] ^ state[a]) >>> 24);
  
  state[c] = (state[c] + state[d]) | 0;
  state[b] = ((state[b] ^ state[c]) << 7) | ((state[b] ^ state[c]) >>> 25);
}

/**
 * ChaCha20 Block Function
 * Generates a 64-byte keystream block
 */
function chacha20Block(
  key: Uint8Array,
  nonce: Uint8Array,
  counter: number
): Uint8Array {
  // Initialize state with constants, key, counter, and nonce
  const state = new Uint32Array(16);
  
  // ChaCha20 constants
  state[0] = 0x61707865; // "expa"
  state[1] = 0x3320646e; // "nd 3"
  state[2] = 0x79622d32; // "2-by"
  state[3] = 0x6b206574; // "te k"
  
  // Key (256-bit)
  for (let i = 0; i < 8; i++) {
    state[4 + i] = (key[i * 4] |
                   (key[i * 4 + 1] << 8) |
                   (key[i * 4 + 2] << 16) |
                   (key[i * 4 + 3] << 24)) >>> 0;
  }
  
  // Counter
  state[12] = counter >>> 0;
  
  // Nonce
  state[13] = (nonce[0] | (nonce[1] << 8) | (nonce[2] << 16) | (nonce[3] << 24)) >>> 0;
  state[14] = (nonce[4] | (nonce[5] << 8) | (nonce[6] << 16) | (nonce[7] << 24)) >>> 0;
  state[15] = (nonce[8] | (nonce[9] << 8) | (nonce[10] << 16) | (nonce[11] << 24)) >>> 0;
  
  // Save initial state
  const initialState = new Uint32Array(state);
  
  // Perform 20 rounds (10 double rounds)
  for (let i = 0; i < 10; i++) {
    // Odd rounds
    quarterRound(state, 0, 4, 8, 12);
    quarterRound(state, 1, 5, 9, 13);
    quarterRound(state, 2, 6, 10, 14);
    quarterRound(state, 3, 7, 11, 15);
    
    // Even rounds
    quarterRound(state, 0, 5, 10, 15);
    quarterRound(state, 1, 6, 11, 12);
    quarterRound(state, 2, 7, 8, 13);
    quarterRound(state, 3, 4, 9, 14);
  }
  
  // Add initial state back
  for (let i = 0; i < 16; i++) {
    state[i] = (state[i] + initialState[i]) >>> 0;
  }
  
  // Convert to bytes
  const keystream = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    keystream[i * 4] = state[i] & 0xff;
    keystream[i * 4 + 1] = (state[i] >>> 8) & 0xff;
    keystream[i * 4 + 2] = (state[i] >>> 16) & 0xff;
    keystream[i * 4 + 3] = (state[i] >>> 24) & 0xff;
  }
  
  return keystream;
}

/**
 * ChaCha20 Stream Cipher
 * Encrypts plaintext by XORing with keystream
 */
function chacha20Encrypt(
  plaintext: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array
): Uint8Array {
  const ciphertext = new Uint8Array(plaintext.length);
  let blockCounter = 0;
  
  for (let i = 0; i < plaintext.length; i += 64) {
    const keystream = chacha20Block(key, nonce, blockCounter);
    const blockSize = Math.min(64, plaintext.length - i);
    
    for (let j = 0; j < blockSize; j++) {
      ciphertext[i + j] = plaintext[i + j] ^ keystream[j];
    }
    
    blockCounter++;
  }
  
  return ciphertext;
}

// ChaCha20 is symmetric, so decryption is the same as encryption
function chacha20Decrypt(
  ciphertext: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array
): Uint8Array {
  return chacha20Encrypt(ciphertext, key, nonce);
}

// ============================================================================
// Poly1305 - One-Time MAC (Message Authentication Code)
// ============================================================================

/**
 * Clamp function for Poly1305 key
 * Ensures certain bits are set/unset for the algorithm
 */
function clamp(r: Uint8Array): void {
  r[3] &= 15;
  r[7] &= 15;
  r[11] &= 15;
  r[15] &= 15;
  r[4] &= 252;
  r[8] &= 252;
  r[12] &= 252;
}

/**
 * Poly1305 MAC Computation
 * Generates a 16-byte authentication tag
 */
function poly1305(message: Uint8Array, key: Uint8Array): Uint8Array {
  // Split key into r (clamping key) and s (secret)
  const r = new Uint8Array(key.slice(0, 16));
  const s = new Uint8Array(key.slice(16, 32));
  
  clamp(r);
  
  // Convert r and s to little-endian numbers
  const rBig = 0n;
  const sBig = 0n;
  let rNum = 0n;
  let sNum = 0n;
  
  for (let i = 0; i < 16; i++) {
    rNum = rNum | (BigInt(r[i]) << BigInt(i * 8));
  }
  
  for (let i = 0; i < 16; i++) {
    sNum = sNum | (BigInt(s[i]) << BigInt(i * 8));
  }
  
  const p = (1n << 130n) - 5n;
  let accumulator = 0n;
  
  // Process message in 16-byte chunks
  for (let i = 0; i < message.length; i += 16) {
    const chunk = new Uint8Array(17);
    const chunkSize = Math.min(16, message.length - i);
    
    for (let j = 0; j < chunkSize; j++) {
      chunk[j] = message[i + j];
    }
    chunk[chunkSize] = 0x01;
    
    // Convert chunk to number
    let chunkNum = 0n;
    for (let j = 0; j < 17; j++) {
      chunkNum = chunkNum | (BigInt(chunk[j]) << BigInt(j * 8));
    }
    
    accumulator = ((accumulator + chunkNum) * rNum) % p;
  }
  
  accumulator = (accumulator + sNum) % ((1n << 128n) - 1n);
  
  // Convert accumulator to bytes
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    tag[i] = Number((accumulator >> BigInt(i * 8)) & 0xFFn);
  }
  
  return tag;
}

// ============================================================================
// Combined Authenticated Encryption: ChaCha20-Poly1305
// ============================================================================

interface EncryptionResult {
  ciphertext: string;
  nonce: string;
  salt: string;
  tag: string;
}

interface DecryptionResult {
  plaintext: string;
  valid: boolean;
}

/**
 * Encrypt and Authenticate
 * Takes plaintext and password, returns encrypted + authenticated data
 */
function chacha20Poly1305Encrypt(
  plaintext: string,
  password: string
): EncryptionResult {
  // Generate random salt and nonce
  const salt = crypto.randomBytes(16);
  const nonce = crypto.randomBytes(12);
  
  // Derive key from password using PBKDF2
  const keyHex = pbkdf2(password, salt.toString('hex'), 100000, 32);
  const key = Buffer.from(keyHex, 'hex');
  
  // Convert plaintext to bytes
  const plaintextBytes = Buffer.from(plaintext, 'utf8');
  
  // Encrypt using ChaCha20
  const ciphertext = chacha20Encrypt(
    new Uint8Array(plaintextBytes),
    new Uint8Array(key),
    new Uint8Array(nonce)
  );
  
  // Generate Poly1305 one-time key from ChaCha20 keystream
  const polyKey = chacha20Block(new Uint8Array(key), new Uint8Array(nonce), 0);
  
  // Create authentication tag
  const aad = Buffer.alloc(0); // Additional Authenticated Data (empty in this case)
  const authData = Buffer.concat([
    Buffer.from(ciphertext),
    aad,
    Buffer.alloc(16 - (ciphertext.length % 16) || 16),
    Buffer.from(aad),
    Buffer.alloc(16 - (aad.length % 16) || 16),
    Buffer.alloc(8), // AAD length (0)
    Buffer.alloc(8), // Ciphertext length
  ]);
  
  // Set ciphertext length in last 8 bytes
  for (let i = 0; i < 8; i++) {
    authData[authData.length - 8 + i] = (ciphertext.length >>> (i * 8)) & 0xff;
  }
  
  const tag = poly1305(new Uint8Array(authData), polyKey);
  
  return {
    ciphertext: Buffer.from(ciphertext).toString('hex'),
    nonce: nonce.toString('hex'),
    salt: salt.toString('hex'),
    tag: Buffer.from(tag).toString('hex'),
  };
}

/**
 * Decrypt and Verify Authentication
 * Verifies the authentication tag and decrypts the ciphertext
 */
function chacha20Poly1305Decrypt(
  ciphertext: string,
  password: string,
  nonce: string,
  salt: string,
  tag: string
): DecryptionResult {
  try {
    // Derive key from password using PBKDF2
    const keyHex = pbkdf2(password, salt, 100000, 32);
    const key = Buffer.from(keyHex, 'hex');
    
    const nonceBytes = Buffer.from(nonce, 'hex');
    const ciphertextBytes = Buffer.from(ciphertext, 'hex');
    const tagBytes = Buffer.from(tag, 'hex');
    
    // Generate Poly1305 one-time key
    const polyKey = chacha20Block(
      new Uint8Array(key),
      new Uint8Array(nonceBytes),
      0
    );
    
    // Reconstruct authentication data
    const aad = Buffer.alloc(0);
    const authData = Buffer.concat([
      ciphertextBytes,
      aad,
      Buffer.alloc(16 - (ciphertextBytes.length % 16) || 16),
      Buffer.alloc(16 - (aad.length % 16) || 16),
      Buffer.alloc(8),
      Buffer.alloc(8),
    ]);
    
    // Set ciphertext length
    for (let i = 0; i < 8; i++) {
      authData[authData.length - 8 + i] = (ciphertextBytes.length >>> (i * 8)) & 0xff;
    }
    
    // Verify tag
    const computedTag = poly1305(new Uint8Array(authData), polyKey);
    let tagValid = true;
    for (let i = 0; i < 16; i++) {
      if (computedTag[i] !== tagBytes[i]) {
        tagValid = false;
      }
    }
    
    if (!tagValid) {
      return { plaintext: '', valid: false };
    }
    
    // Decrypt
    const plaintext = chacha20Decrypt(
      new Uint8Array(ciphertextBytes),
      new Uint8Array(key),
      new Uint8Array(nonceBytes)
    );
    
    return {
      plaintext: Buffer.from(plaintext).toString('utf8'),
      valid: true,
    };
  } catch (error) {
    return { plaintext: '', valid: false };
  }
}

// ============================================================================
// Export Functions
// ============================================================================

export const cryptoAlgorithms = {
  // Individual algorithms
  pbkdf2,
  chacha20Encrypt,
  chacha20Decrypt,
  poly1305,
  
  // Combined authenticated encryption
  chacha20Poly1305Encrypt,
  chacha20Poly1305Decrypt,
};

export type { EncryptionResult, DecryptionResult };
