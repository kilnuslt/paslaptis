// const keyPair = await crypto.subtle.generateKey('MLKEM1024-P384', false, [
//   'encapsulateBits',
//   'decapsulateBits',
// ]);
//
// console.log(keyPair);

const hasher = Bun.CryptoHasher.hash('sha256', 'paslaptis-asymmetric');

console.log(hasher.byteLength);
