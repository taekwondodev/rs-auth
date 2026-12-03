use std::fmt;
use std::io::{Read, Write};

use anyhow::{Context, bail};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use hkdf::Hkdf;
use sha2::Sha256;

pub const BACKUP_MAGIC: &[u8; 10] = b"RSAUTHBAK\x01";
pub const MIN_ENCRYPTION_KEY_BYTES: usize = 32;
pub const CHUNK_PLAINTEXT_SIZE: usize = 64 * 1024;

const TAG_LEN: usize = 16;
const SALT_LEN: usize = 16;
const NONCE_PREFIX_LEN: usize = 4;
const HEADER_LEN: usize = BACKUP_MAGIC.len() + SALT_LEN + NONCE_PREFIX_LEN;
const FRAME_HEADER_LEN: usize = 1 + 4;
const FLAG_INTERMEDIATE: u8 = 0x00;
const FLAG_FINAL: u8 = 0x01;
const HKDF_INFO: &[u8] = b"rs-auth-backup-v1-aes-256-gcm";
const MAX_CHUNK_CIPHERTEXT_LEN: usize = CHUNK_PLAINTEXT_SIZE + TAG_LEN;

/// Validated backup master key (`BACKUP_ENCRYPTION_KEY`, at least 32 bytes),
/// kept strictly independent of `JWT_SECRET_KEY`.
#[derive(Clone, PartialEq, Eq)]
pub struct BackupEncryptionKey(String);

impl BackupEncryptionKey {
    pub fn new(raw: impl Into<String>) -> anyhow::Result<Self> {
        let key = raw.into();
        if key.len() < MIN_ENCRYPTION_KEY_BYTES {
            bail!("BACKUP_ENCRYPTION_KEY must be at least {MIN_ENCRYPTION_KEY_BYTES} bytes long");
        }
        Ok(Self(key))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for BackupEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupEncryptionKey([REDACTED])")
    }
}

fn derive_file_key(
    master_key: &BackupEncryptionKey,
    salt: &[u8; SALT_LEN],
) -> anyhow::Result<LessSafeKey> {
    let hk = Hkdf::<Sha256>::new(Some(salt), master_key.as_bytes());
    let mut key_bytes = [0u8; 32];
    hk.expand(HKDF_INFO, &mut key_bytes)
        .map_err(|_| anyhow::anyhow!("HKDF expansion failed for backup file key"))?;
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| anyhow::anyhow!("failed to construct AES-256-GCM key"))?;
    Ok(LessSafeKey::new(unbound))
}

fn build_chunk_nonce(nonce_prefix: &[u8; NONCE_PREFIX_LEN], chunk_index: u64) -> Nonce {
    let mut raw = [0u8; NONCE_LEN];
    raw[..NONCE_PREFIX_LEN].copy_from_slice(nonce_prefix);
    raw[NONCE_PREFIX_LEN..].copy_from_slice(&chunk_index.to_be_bytes());
    Nonce::assume_unique_for_key(raw)
}

fn build_chunk_aad(
    header: &[u8; HEADER_LEN],
    chunk_index: u64,
    flag: u8,
) -> [u8; HEADER_LEN + 8 + 1] {
    let mut aad = [0u8; HEADER_LEN + 8 + 1];
    aad[..HEADER_LEN].copy_from_slice(header);
    aad[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&chunk_index.to_be_bytes());
    aad[HEADER_LEN + 8] = flag;
    aad
}

fn read_chunk_exact<R: Read>(reader: &mut R, buf: &mut [u8]) -> anyhow::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err).context("failed reading plaintext backup stream"),
        }
    }
    Ok(filled)
}

/// Streams plaintext from `reader` into `writer` as a versioned, chunked
/// AES-256-GCM archive (`RSAUTHBAK\x01`). Returns total encrypted bytes written.
pub fn encrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    master_key: &BackupEncryptionKey,
) -> anyhow::Result<u64> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|err| anyhow::anyhow!("getrandom salt failed: {err}"))?;
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    getrandom::fill(&mut nonce_prefix)
        .map_err(|err| anyhow::anyhow!("getrandom nonce prefix failed: {err}"))?;

    let mut header = [0u8; HEADER_LEN];
    header[..BACKUP_MAGIC.len()].copy_from_slice(BACKUP_MAGIC);
    header[BACKUP_MAGIC.len()..BACKUP_MAGIC.len() + SALT_LEN].copy_from_slice(&salt);
    header[BACKUP_MAGIC.len() + SALT_LEN..].copy_from_slice(&nonce_prefix);

    let key = derive_file_key(master_key, &salt)?;
    writer
        .write_all(&header)
        .context("failed to write backup archive header")?;
    let mut total_written = HEADER_LEN as u64;

    let mut current = vec![0u8; CHUNK_PLAINTEXT_SIZE];
    let mut next = vec![0u8; CHUNK_PLAINTEXT_SIZE];
    let mut current_len = read_chunk_exact(reader, &mut current)?;
    let mut chunk_index: u64 = 0;
    let mut seal_buf = Vec::with_capacity(MAX_CHUNK_CIPHERTEXT_LEN);

    loop {
        let next_len = if current_len == CHUNK_PLAINTEXT_SIZE {
            read_chunk_exact(reader, &mut next)?
        } else {
            0
        };
        let is_final = next_len == 0;
        let flag = if is_final {
            FLAG_FINAL
        } else {
            FLAG_INTERMEDIATE
        };

        seal_buf.clear();
        seal_buf.extend_from_slice(&current[..current_len]);
        let nonce = build_chunk_nonce(&nonce_prefix, chunk_index);
        let aad = build_chunk_aad(&header, chunk_index, flag);
        key.seal_in_place_append_tag(nonce, Aad::from(&aad), &mut seal_buf)
            .map_err(|_| anyhow::anyhow!("AES-256-GCM encryption failed on chunk {chunk_index}"))?;

        let frame_len =
            u32::try_from(seal_buf.len()).context("encrypted chunk exceeds u32 frame length")?;
        let mut frame_header = [0u8; FRAME_HEADER_LEN];
        frame_header[0] = flag;
        frame_header[1..].copy_from_slice(&frame_len.to_be_bytes());

        writer
            .write_all(&frame_header)
            .context("failed to write encrypted frame header")?;
        writer
            .write_all(&seal_buf)
            .context("failed to write encrypted frame payload")?;
        total_written += (FRAME_HEADER_LEN + seal_buf.len()) as u64;

        if is_final {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
        chunk_index = chunk_index
            .checked_add(1)
            .context("backup archive chunk counter overflow")?;
    }

    writer
        .flush()
        .context("failed to flush encrypted backup archive")?;
    Ok(total_written)
}

/// Verifies and streams plaintext from an encrypted `RSAUTHBAK\x01` archive in
/// `reader` into `writer`. Fails closed on wrong keys, tampering, reordering,
/// truncation, or trailing bytes.
pub fn decrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    master_key: &BackupEncryptionKey,
) -> anyhow::Result<u64> {
    let mut header = [0u8; HEADER_LEN];
    reader
        .read_exact(&mut header)
        .context("failed to read backup archive header")?;
    if &header[..BACKUP_MAGIC.len()] != BACKUP_MAGIC {
        bail!("invalid backup archive magic or unsupported format version");
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&header[BACKUP_MAGIC.len()..BACKUP_MAGIC.len() + SALT_LEN]);
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    nonce_prefix.copy_from_slice(&header[BACKUP_MAGIC.len() + SALT_LEN..]);

    let key = derive_file_key(master_key, &salt)?;
    let mut chunk_index: u64 = 0;
    let mut total_plaintext: u64 = 0;
    let mut frame_buf = Vec::with_capacity(MAX_CHUNK_CIPHERTEXT_LEN);

    loop {
        let mut frame_header = [0u8; FRAME_HEADER_LEN];
        match reader.read_exact(&mut frame_header) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                bail!("truncated backup archive: missing final chunk");
            }
            Err(err) => return Err(err).context("failed to read encrypted frame header"),
        }

        let flag = frame_header[0];
        if flag != FLAG_INTERMEDIATE && flag != FLAG_FINAL {
            bail!("corrupt backup archive: invalid frame flag {flag:#04x}");
        }
        let ciphertext_len = u32::from_be_bytes([
            frame_header[1],
            frame_header[2],
            frame_header[3],
            frame_header[4],
        ]) as usize;
        if !(TAG_LEN..=MAX_CHUNK_CIPHERTEXT_LEN).contains(&ciphertext_len) {
            bail!("corrupt backup archive: invalid frame length {ciphertext_len}");
        }

        frame_buf.resize(ciphertext_len, 0);
        reader
            .read_exact(&mut frame_buf)
            .context("truncated backup archive: incomplete chunk payload")?;

        let nonce = build_chunk_nonce(&nonce_prefix, chunk_index);
        let aad = build_chunk_aad(&header, chunk_index, flag);
        let plaintext = key
            .open_in_place(nonce, Aad::from(&aad), &mut frame_buf)
            .map_err(|_| {
                anyhow::anyhow!(
                    "backup decryption failed on chunk {chunk_index}: wrong key or tampered archive"
                )
            })?;

        if flag == FLAG_FINAL {
            let mut trailing = [0u8; 1];
            match reader.read(&mut trailing) {
                Ok(0) => {}
                Ok(_) => {
                    bail!("corrupt backup archive: unexpected trailing bytes after final chunk")
                }
                Err(err) => return Err(err).context("failed checking end of backup archive"),
            }
        }

        writer
            .write_all(plaintext)
            .context("failed to write decrypted backup stream")?;
        total_plaintext += plaintext.len() as u64;

        if flag == FLAG_FINAL {
            break;
        }

        chunk_index = chunk_index
            .checked_add(1)
            .context("backup archive chunk counter overflow")?;
    }

    writer
        .flush()
        .context("failed to flush decrypted backup stream")?;
    Ok(total_plaintext)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn test_key() -> BackupEncryptionKey {
        BackupEncryptionKey::new("0123456789abcdef0123456789abcdef").unwrap()
    }

    #[test]
    fn key_enforces_minimum_length_and_redacts_debug() {
        assert!(BackupEncryptionKey::new("too-short").is_err());
        let key = test_key();
        assert_eq!(format!("{key:?}"), "BackupEncryptionKey([REDACTED])");
    }

    #[test]
    fn round_trips_empty_exact_boundary_and_multi_chunk_payloads() {
        let key = test_key();
        let payloads: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"small backup payload".to_vec(),
            vec![0xAB; CHUNK_PLAINTEXT_SIZE],
            (0..(CHUNK_PLAINTEXT_SIZE * 2 + 1337))
                .map(|i| (i % 251) as u8)
                .collect(),
        ];

        for plaintext in payloads {
            let mut encrypted = Vec::new();
            encrypt_stream(&mut Cursor::new(&plaintext), &mut encrypted, &key).unwrap();

            let mut decrypted = Vec::new();
            let written =
                decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted, &key).unwrap();
            assert_eq!(written as usize, plaintext.len());
            assert_eq!(decrypted, plaintext);
        }
    }

    #[test]
    fn rejects_wrong_key_tampering_truncation_and_trailing_bytes() {
        let key = test_key();
        let wrong_key = BackupEncryptionKey::new("fedcba9876543210fedcba9876543210").unwrap();
        let plaintext = vec![0x42u8; CHUNK_PLAINTEXT_SIZE + 500];

        let mut encrypted = Vec::new();
        encrypt_stream(&mut Cursor::new(&plaintext), &mut encrypted, &key).unwrap();

        let mut out = Vec::new();
        assert!(decrypt_stream(&mut Cursor::new(&encrypted), &mut out, &wrong_key).is_err());

        let mut tampered_cipher = encrypted.clone();
        let mid = tampered_cipher.len() / 2;
        tampered_cipher[mid] ^= 0x01;
        out.clear();
        assert!(decrypt_stream(&mut Cursor::new(&tampered_cipher), &mut out, &key).is_err());

        let mut tampered_header = encrypted.clone();
        tampered_header[0] ^= 0xFF;
        out.clear();
        assert!(decrypt_stream(&mut Cursor::new(&tampered_header), &mut out, &key).is_err());

        let truncated_mid_chunk = &encrypted[..encrypted.len() - 10];
        out.clear();
        assert!(decrypt_stream(&mut Cursor::new(truncated_mid_chunk), &mut out, &key).is_err());

        let first_frame_end = HEADER_LEN + FRAME_HEADER_LEN + CHUNK_PLAINTEXT_SIZE + TAG_LEN;
        let truncated_after_first_chunk = &encrypted[..first_frame_end];
        out.clear();
        let err = decrypt_stream(
            &mut Cursor::new(truncated_after_first_chunk),
            &mut out,
            &key,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("missing final chunk"),
            "unexpected error: {err}"
        );

        let mut with_trailing = encrypted.clone();
        with_trailing.push(0x00);
        out.clear();
        let err = decrypt_stream(&mut Cursor::new(&with_trailing), &mut out, &key).unwrap_err();
        assert!(
            err.to_string().contains("trailing bytes"),
            "unexpected error: {err}"
        );
        assert_eq!(
            out.len(),
            CHUNK_PLAINTEXT_SIZE,
            "final chunk plaintext must NOT be emitted when trailing bytes are present"
        );

        let mut single_chunk_encrypted = Vec::new();
        encrypt_stream(
            &mut Cursor::new(b"single-chunk-dump"),
            &mut single_chunk_encrypted,
            &key,
        )
        .unwrap();
        single_chunk_encrypted.push(0x00);
        out.clear();
        assert!(decrypt_stream(&mut Cursor::new(&single_chunk_encrypted), &mut out, &key).is_err());
        assert!(
            out.is_empty(),
            "single-chunk archive with trailing bytes must emit zero plaintext"
        );

        let mut swapped = Vec::with_capacity(encrypted.len());
        swapped.extend_from_slice(&encrypted[..HEADER_LEN]);
        swapped.extend_from_slice(&encrypted[first_frame_end..]);
        swapped.extend_from_slice(&encrypted[HEADER_LEN..first_frame_end]);
        out.clear();
        assert!(
            decrypt_stream(&mut Cursor::new(&swapped), &mut out, &key).is_err(),
            "swapped chunks must fail AAD verification"
        );

        let mut flipped_flag = encrypted.clone();
        flipped_flag[HEADER_LEN] = FLAG_FINAL;
        out.clear();
        assert!(
            decrypt_stream(&mut Cursor::new(&flipped_flag), &mut out, &key).is_err(),
            "flipping intermediate chunk flag to final must fail AAD verification"
        );
    }
}
