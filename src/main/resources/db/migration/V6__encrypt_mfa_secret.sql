-- MFA secrets are now stored as AES-256-GCM ciphertext (see MfaSecretCipher):
-- "enc:v1:" + base64(iv || ciphertext+tag) for a 32-char base32 secret is
-- ~87 chars, so widen the column. Existing plaintext rows are still read
-- (decryptOrPlaintext falls back) and migrate to ciphertext on re-enrollment.
ALTER TABLE users ALTER COLUMN mfa_secret TYPE varchar(256);
