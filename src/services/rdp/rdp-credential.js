'use strict';

const crypto = require('crypto');

/** Handles E2EE decryption of server credentials (the Credential Manager of Windows: ./rdp-saved.js). */
class RdpCredentialHandler {
  constructor(log) {
    this.log = log;
    this._clientKeyPair = null;
  }

  /**
   * Generate an ephemeral ECDH key pair for E2EE credential exchange.
   * @returns {{ publicKey: string, privateKey: string }}
   */
  generateKeyPair() {
    const ecdh = crypto.createECDH('prime256v1');
    ecdh.generateKeys();
    this._clientKeyPair = {
      publicKey: ecdh.getPublicKey('base64'),
      privateKey: ecdh,
    };
    return { publicKey: this._clientKeyPair.publicKey };
  }

  /**
   * Decrypt credentials received from server (encrypted with our public key).
   * Server encrypts with AES-256-GCM using ECDH shared secret + HKDF-SHA256.
   * @param {object} encrypted - { data, iv, authTag, serverPublicKey }
   * @returns {{ username: string, password: string, domain?: string }}
   */
  decryptCredentials(encrypted) {
    if (!this._clientKeyPair) {
      throw new Error('No client key pair generated. Call generateKeyPair() first.');
    }

    // Derive shared secret from server's public key + our private key
    const serverPubBuf = Buffer.from(encrypted.serverPublicKey, 'base64');
    const sharedSecret = this._clientKeyPair.privateKey.computeSecret(serverPubBuf);

    // Derive AES-256 key via HKDF-SHA256 (must match server parameters)
    const clientPubBuf = this._clientKeyPair.privateKey.getPublicKey();
    const salt = Buffer.concat([clientPubBuf, serverPubBuf]);
    const aesKey = crypto.hkdfSync('sha256', sharedSecret, salt, 'gatecontrol-rdp-e2ee-v1', 32);

    // Decrypt AES-256-GCM
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      Buffer.from(aesKey),
      Buffer.from(encrypted.iv, 'base64')
    );
    decipher.setAuthTag(Buffer.from(encrypted.authTag, 'base64'));

    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(encrypted.data, 'base64')),
      decipher.final(),
    ]);

    const credentials = JSON.parse(decrypted.toString('utf-8'));
    this.log.info('Credentials decrypted successfully (E2EE)');

    // Clear key pair after use
    this._clientKeyPair = null;

    return credentials;
  }
}

module.exports = RdpCredentialHandler;
