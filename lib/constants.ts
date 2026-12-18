import { ABYTES, HEADER_BYTES } from './crypto-secretstream';

export const STREAM_ABYTES = ABYTES;
export const MAX_FILE_SIZE = 1024 * 1024 * 1024;
export const CHUNK_SIZE = 64 * 1024 * 1024;
export const CHUNK_DELAY_MS = 300;
export const SALTBYTES = 16;
export const SIGNATURES = {
  symmetric: 'da9422ccc3f3990b4034aa6cf9787d2521a05c20a590061d7fa4d56011c9e593',
  asymmetric: 'd833b386b10f5e5ce22f446638db35eb1aca901261e3a955e46bec4bb50e97bd',
} as const;

export const ENCRYPTED_FILE_EXTENSION = '.pslpts';
export const SIGNATURE_BYTES = 64;
export const FILE_FORMAT_VERSION = 1;
export const FILE_FORMAT_VERSION_BYTES = 1;
export const FILE_EXTENSION_BYTES = 16;
export const FILE_PREFIX_BYTES = SIGNATURE_BYTES + FILE_FORMAT_VERSION_BYTES + FILE_EXTENSION_BYTES;
export const STREAM_HEADER_BYTES = HEADER_BYTES;
export const KEM_CIPHERTEXT_BYTES = 1665;
export const SYMMETRIC_FILE_HEADER_BYTES = FILE_PREFIX_BYTES + SALTBYTES + STREAM_HEADER_BYTES;
export const ASYMMETRIC_FILE_HEADER_BYTES =
  FILE_PREFIX_BYTES + KEM_CIPHERTEXT_BYTES + STREAM_HEADER_BYTES;

export const MIN_PASSWORD_LENGTH = 12;
export const TRANSFORM_TRANSITION = {
  duration: 0.3,
  ease: [0.22, 1, 0.36, 1] as const,
};
