const hasher = Bun.CryptoHasher.hash('sha256', 'paslaptis-asymmetric');

const text = new TextEncoder().encode(
  'da9422ccc3f3990b4034aa6cf9787d2521a05c20a590061d7fa4d56011c9e593',
);

console.log(text.byteLength);
