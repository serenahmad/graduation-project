'use client';

import { useState } from 'react';
import { cryptoAlgorithms, type EncryptionResult } from './lib/cryptoAlgorithms';

export default function Home() {
  const [algorithm, setAlgorithm] = useState('');
  const [mode, setMode] = useState<'encrypt' | 'decrypt'>('encrypt');
  const [inputText, setInputText] = useState('');
  const [key, setKey] = useState('');
  const [result, setResult] = useState('');
  const [showCopyBtn, setShowCopyBtn] = useState(false);
  const [loading, setLoading] = useState(false);
  const [fullResult, setFullResult] = useState<EncryptionResult | null>(null);
  const [decryptData, setDecryptData] = useState({
    ciphertext: '',
    nonce: '',
    salt: '',
    tag: '',
  });

  const handleProcess = async () => {
    if (!algorithm) {
      alert('Please select an algorithm');
      return;
    }
    if (!inputText) {
      alert('Please enter text to process');
      return;
    }
    if (!key) {
      alert('Please enter a key/password');
      return;
    }

    setLoading(true);

    try {
      if (mode === 'encrypt') {
        // Encryption mode
        const encrypted = cryptoAlgorithms.chacha20Poly1305Encrypt(inputText, key);
        setFullResult(encrypted);
        
        // Display formatted result
        const resultText = `🔐 ENCRYPTED DATA\n\n` +
          `Ciphertext:\n${encrypted.ciphertext}\n\n` +
          `Nonce: ${encrypted.nonce}\n` +
          `Salt: ${encrypted.salt}\n` +
          `Auth Tag: ${encrypted.tag}`;
        
        setResult(resultText);
        setShowCopyBtn(true);
      } else {
        // Decryption mode
        if (!decryptData.ciphertext || !decryptData.nonce || !decryptData.salt || !decryptData.tag) {
          alert('Please fill in all decryption fields (ciphertext, nonce, salt, tag)');
          return;
        }

        const decrypted = cryptoAlgorithms.chacha20Poly1305Decrypt(
          decryptData.ciphertext,
          key,
          decryptData.nonce,
          decryptData.salt,
          decryptData.tag
        );

        if (decrypted.valid) {
          setResult(`✅ DECRYPTED (Authentication Verified)\n\n${decrypted.plaintext}`);
          setShowCopyBtn(true);
        } else {
          setResult('❌ DECRYPTION FAILED\n\nAuthentication tag mismatch. Data may be corrupted or tampered with.');
          setShowCopyBtn(false);
        }
      }
    } catch (error) {
      setResult(`❌ ERROR: ${error instanceof Error ? error.message : 'Unknown error'}`);
      setShowCopyBtn(false);
    } finally {
      setLoading(false);
    }
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(result);
    alert('Copied to clipboard!');
  };

  const handleCopyDecryptData = () => {
    if (!fullResult) return;
    const data = `CIPHERTEXT: ${fullResult.ciphertext}\nNONCE: ${fullResult.nonce}\nSALT: ${fullResult.salt}\nTAG: ${fullResult.tag}`;
    navigator.clipboard.writeText(data);
    alert('Decryption data copied!');
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-pink-200 to-pink-200 flex items-center justify-center p-4">
      <div className="bg-gradient-to-br from-pink-200 to-pink-500 rounded-3xl shadow-xl p-12 w-full max-w-2xl border border-slate-200">
        {/* Header */}
        <div className="text-center mb-8">
          <h1 className="text-4xl font-bold text-white mb-2">Crypto Sisi</h1>
          <p className="text-white text-sm">ChaCha20-Poly1305 Authenticated Encryption</p>
        </div>

        {/* Form */}
        <div className="space-y-6">
          {/* Algorithm */}
          <div className="grid grid-cols-2 gap-6">
            <div>
              <label className="block text-sm font-semibold text-slate-700 uppercase tracking-wide mb-2">
                Algorithm
              </label>
              <select
                value={algorithm}
                onChange={(e) => setAlgorithm(e.target.value)}
                className="w-full px-4 py-3 border-2 border-slate-300 rounded-xl focus:outline-none focus:border-slate-900 transition-colors font-mono text-sm"
              >
                <option value="">Select algorithm</option>
                <option value="chacha20-poly1305">ChaCha20-Poly1305</option>
              </select>
            </div>

            {/* Mode */}
            <div>
              <label className="block text-sm font-semibold text-slate-700 uppercase tracking-wide mb-2">
                Mode
              </label>
              <div className="flex gap-6 pt-2">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="radio"
                    name="mode"
                    value="encrypt"
                    checked={mode === 'encrypt'}
                    onChange={(e) => setMode(e.target.value as 'encrypt' | 'decrypt')}
                    className="w-4 h-4 accent-slate-900"
                  />
                  <span className="text-sm text-slate-700 font-medium">Encrypt</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="radio"
                    name="mode"
                    value="decrypt"
                    checked={mode === 'decrypt'}
                    onChange={(e) => setMode(e.target.value as 'encrypt' | 'decrypt')}
                    className="w-4 h-4 accent-slate-900"
                  />
                  <span className="text-sm text-slate-700 font-medium">Decrypt</span>
                </label>
              </div>
            </div>
          </div>

          {/* Encryption Mode */}
          {mode === 'encrypt' && (
            <>
              {/* Input Text */}
              <div>
                <label className="block text-sm font-semibold text-slate-700 uppercase tracking-wide mb-2">
                  Plaintext
                </label>
                <textarea
                  value={inputText}
                  onChange={(e) => setInputText(e.target.value)}
                  placeholder="Enter text to encrypt..."
                  className="w-full px-4 py-3 border-2 border-slate-300 rounded-xl focus:outline-none focus:border-slate-900 transition-colors font-mono text-sm min-h-28 resize-none"
                />
              </div>

              {/* Password */}
              <div>
                <label className="block text-sm font-semibold text-slate-700 uppercase tracking-wide mb-2">
                  Password
                </label>
                <input
                  type="password"
                  value={key}
                  onChange={(e) => setKey(e.target.value)}
                  placeholder="Enter a strong password..."
                  className="w-full px-4 py-3 border-2 border-slate-300 rounded-xl focus:outline-none focus:border-slate-900 transition-colors font-mono text-sm"
                />
              </div>
            </>
          )}

          {/* Decryption Mode */}
          {mode === 'decrypt' && (
            <>
              {/* Ciphertext */}
              <div>
                <label className="block text-sm font-semibold text-slate-700 uppercase tracking-wide mb-2">
                  Ciphertext
                </label>
                <textarea
                  value={decryptData.ciphertext}
                  onChange={(e) => setDecryptData({ ...decryptData, ciphertext: e.target.value })}
                  placeholder="Paste ciphertext hex..."
                  className="w-full px-4 py-3 border-2 border-slate-300 rounded-xl focus:outline-none focus:border-slate-900 transition-colors font-mono text-xs min-h-24 resize-none"
                />
              </div>

              {/* Nonce */}
              <div>
                <label className="block text-sm font-semibold text-slate-700 uppercase tracking-wide mb-2">
                  Nonce
                </label>
                <input
                  type="text"
                  value={decryptData.nonce}
                  onChange={(e) => setDecryptData({ ...decryptData, nonce: e.target.value })}
                  placeholder="Paste nonce hex..."
                  className="w-full px-4 py-3 border-2 border-slate-300 rounded-xl focus:outline-none focus:border-slate-900 transition-colors font-mono text-xs"
                />
              </div>

              {/* Salt */}
              <div>
                <label className="block text-sm font-semibold text-slate-700 uppercase tracking-wide mb-2">
                  Salt
                </label>
                <input
                  type="text"
                  value={decryptData.salt}
                  onChange={(e) => setDecryptData({ ...decryptData, salt: e.target.value })}
                  placeholder="Paste salt hex..."
                  className="w-full px-4 py-3 border-2 border-slate-300 rounded-xl focus:outline-none focus:border-slate-900 transition-colors font-mono text-xs"
                />
              </div>

              {/* Tag */}
              <div>
                <label className="block text-sm font-semibold text-slate-700 uppercase tracking-wide mb-2">
                  Auth Tag
                </label>
                <input
                  type="text"
                  value={decryptData.tag}
                  onChange={(e) => setDecryptData({ ...decryptData, tag: e.target.value })}
                  placeholder="Paste authentication tag hex..."
                  className="w-full px-4 py-3 border-2 border-slate-300 rounded-xl focus:outline-none focus:border-slate-900 transition-colors font-mono text-xs"
                />
              </div>

              {/* Password */}
              <div>
                <label className="block text-sm font-semibold text-slate-700 uppercase tracking-wide mb-2">
                  Password
                </label>
                <input
                  type="password"
                  value={key}
                  onChange={(e) => setKey(e.target.value)}
                  placeholder="Enter the password used for encryption..."
                  className="w-full px-4 py-3 border-2 border-slate-300 rounded-xl focus:outline-none focus:border-slate-900 transition-colors font-mono text-sm"
                />
              </div>
            </>
          )}

          {/* Result */}
          <div>
            <label className="block text-sm font-semibold text-slate-700 uppercase tracking-wide mb-2">
              Result
            </label>
            <textarea
              value={result}
              placeholder="Result will appear here..."
              readOnly
              className="w-full px-4 py-3 border-2 border-slate-300 rounded-xl bg-white text-slate-700 font-mono text-xs min-h-40 resize-none cursor-not-allowed whitespace-pre-wrap break-all"
            />
            {showCopyBtn && (
              <div className="flex gap-2 mt-2">
                <button
                  onClick={handleCopy}
                  className="flex-1 px-4 py-2 bg-white hover:bg-slate-100 border border-slate-300 text-slate-700 text-sm font-medium rounded-lg transition-colors"
                >
                  Copy Result
                </button>
                {mode === 'encrypt' && fullResult && (
                  <button
                    onClick={handleCopyDecryptData}
                    className="flex-1 px-4 py-2 bg-white hover:bg-slate-100 border border-slate-300 text-slate-700 text-sm font-medium rounded-lg transition-colors"
                  >
                    Copy Decrypt Data
                  </button>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Process Button */}
        <button
          onClick={handleProcess}
          disabled={loading}
          className="w-full mt-8 px-6 py-3 bg-slate-900 text-white font-semibold rounded-xl hover:bg-slate-800 active:translate-y-0.5 transition-all shadow-lg hover:shadow-xl text-sm uppercase tracking-wide disabled:opacity-50 disabled:cursor-not-allowed"
        >
          {loading ? 'Processing...' : mode === 'encrypt' ? 'Encrypt' : 'Decrypt'}
        </button>

        {/* Info Text */}
        <p className="text-center text-xs text-white italic mt-6 font-medium">
          🔐 Military-grade encryption. Zero data logging.
        </p>
      </div>
    </div>
  );
}
