// server.js (simplified bs58 handling)
const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const nacl = require('tweetnacl');
const bs58 = require('bs58');
const path = require('path');

const app = express();
app.use(cors());
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, 'public')));

// Multicodec prefix for ed25519-pub: 0xED 0x01
const ED25519_MULTICODEC = Uint8Array.from([0xED, 0x01]);

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function toUint8(input) {
  if (input instanceof Uint8Array) return input;
  if (Buffer.isBuffer(input)) return new Uint8Array(input);
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (Array.isArray(input)) return Uint8Array.from(input);
  throw new Error('Cannot convert to Uint8Array: ' + typeof input);
}

// Simplified bs58 wrapper - most bs58 packages follow this pattern
function b58Encode(data) {
  try {
    const u8 = toUint8(data);
    console.log('[b58Encode] Input length:', u8.length, 'Type:', typeof bs58);
    
    // Try the most common patterns
    if (typeof bs58.encode === 'function') {
      return bs58.encode(Buffer.from(u8));
    }
    if (typeof bs58 === 'function') {
      return bs58(Buffer.from(u8));
    }
    if (bs58.default && typeof bs58.default.encode === 'function') {
      return bs58.default.encode(Buffer.from(u8));
    }
    
    throw new Error('No valid bs58 encode method found');
  } catch (err) {
    console.error('[b58Encode] Error:', err.message);
    console.error('[b58Encode] bs58 object keys:', Object.keys(bs58));
    throw err;
  }
}

function b58Decode(str) {
  try {
    console.log('[b58Decode] Decoding:', str);
    
    if (typeof bs58.decode === 'function') {
      return toUint8(bs58.decode(str));
    }
    if (typeof bs58 === 'function' && bs58.decode) {
      return toUint8(bs58.decode(str));
    }
    if (bs58.default && typeof bs58.default.decode === 'function') {
      return toUint8(bs58.default.decode(str));
    }
    
    throw new Error('No valid bs58 decode method found');
  } catch (err) {
    console.error('[b58Decode] Error:', err.message);
    throw err;
  }
}

function buildDidFromPub(pubKeyBytes) {
  const pubU8 = toUint8(pubKeyBytes);
  const mc = concat(ED25519_MULTICODEC, pubU8);
  const b58 = b58Encode(mc);
  return 'did:key:z' + b58;
}

app.post('/generate', (req, res) => {
  try {
    console.log('[generate] Generating new keypair...');
    console.log('[generate] bs58 available methods:', Object.keys(bs58));
    
    const kp = nacl.sign.keyPair();
    console.log('[generate] Keypair lengths - public:', kp.publicKey.length, 'secret:', kp.secretKey.length);
    console.log('[generate] Public key type:', kp.publicKey.constructor.name);
    
    const publicKeyBase58 = b58Encode(kp.publicKey);
    const privateKeyBase58 = b58Encode(kp.secretKey);
    const did = buildDidFromPub(kp.publicKey);

    console.log('[generate] Success - DID:', did);
    res.json({ did, publicKeyBase58, privateKeyBase58 });
  } catch (err) {
    console.error('[generate] ERROR:', err.stack || err);
    res.status(500).json({ 
      error: 'generate_failed', 
      message: err.message,
      bs58Methods: Object.keys(bs58)
    });
  }
});

app.post('/sign', (req, res) => {
  try {
    const { privateKeyBase58, message } = req.body;
    if (!privateKeyBase58 || typeof message !== 'string') {
      return res.status(400).json({ error: 'missing_privateKey_or_message' });
    }
    
    const secretU8 = b58Decode(privateKeyBase58);

    let secretKey;
    if (secretU8.length === 32) {
      secretKey = nacl.sign.keyPair.fromSeed(secretU8).secretKey;
    } else if (secretU8.length === 64) {
      secretKey = secretU8;
    } else {
      return res.status(400).json({ error: 'invalid_private_key_length', length: secretU8.length });
    }

    const msgBytes = Buffer.from(message, 'utf8');
    const signature = nacl.sign.detached(new Uint8Array(msgBytes), secretKey);
    const signatureBase58 = b58Encode(signature);
    
    res.json({ signatureBase58 });
  } catch (err) {
    console.error('[sign] ERROR:', err.stack || err);
    res.status(500).json({ error: 'sign_failed', message: err.message });
  }
});

app.post('/verify', (req, res) => {
  try {
    const { publicKeyBase58, message, signatureBase58 } = req.body;
    if (!publicKeyBase58 || typeof message !== 'string' || !signatureBase58) {
      return res.status(400).json({ error: 'missing_fields' });
    }
    
    const pub = b58Decode(publicKeyBase58);
    const sig = b58Decode(signatureBase58);
    const msgBytes = Buffer.from(message, 'utf8');
    
    const ok = nacl.sign.detached.verify(new Uint8Array(msgBytes), new Uint8Array(sig), new Uint8Array(pub));
    res.json({ verified: !!ok });
  } catch (err) {
    console.error('[verify] ERROR:', err.stack || err);
    res.status(500).json({ error: 'verify_failed', message: err.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`did:key demo backend listening on http://localhost:${PORT}`);
  console.log('bs58 package info:', {
    type: typeof bs58,
    hasEncode: typeof bs58.encode,
    hasDecode: typeof bs58.decode,
    keys: Object.keys(bs58)
  });
});