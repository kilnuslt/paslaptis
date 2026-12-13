export const MAX_FILE_SIZE = 1024 * 1024 * 1024;
export const SALTBYTES = 16;
export const CHUNK_SIZE = 64 * 1024 * 1024;
export const crypto_secretstream_xchacha20poly1305_ABYTES = 17;
export const encoder = new TextEncoder();
export const decoder = new TextDecoder();
export const SIGNATURES = {
  symmetric: 'da9422ccc3f3990b4034aa6cf9787d2521a05c20a590061d7fa4d56011c9e593',
  asymmetric: 'd833b386b10f5e5ce22f446638db35eb1aca901261e3a955e46bec4bb50e97bd',
} as const;
