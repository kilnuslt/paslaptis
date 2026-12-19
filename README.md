<p align="center">
  <a href="https://pslpts.vercel.app"><img src="https://i.imgur.com/R8HAPQd.png" alt="Logo" height=80></a>
</p>

---

Paslaptis is an easy-to-use web tool for post-quantum file encryption and digital signing.

Files never leave your device, we don't track you. The app is deployed on [Vercel](https://pslpts.vercel.app/) and [Cloudflare](https://pslpts.pages.dev/).

## Features

- 🔒 **Post-quantum security**: hybrid key establishment and NIST-standardized algorithms at the highest security category
- 🔁 **Encryption and decryption**: protect files with a password or with a public key
- 🖋️ **Digital signatures**: sign, verify, and share files
- 🗝️ **Key generation**: create asymmetric key pairs for encryption and signing
- 🛡️ **Private by design**: completely local, no trackers
- 🌼 **Accessible**: built with keyboard navigation and screen readers in mind

## Browser Compatibility

All modern browser releases since roughly 2024 are supported. Don't use IE.

- Safari 18.2 or later
- Firefox 147 or later
- Chrome 140 or later

## Security

Paslaptis provides quantum-resistant authenticated encryption with the highest security margins available and is compliant with [CNSA 2.0](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF).

### Stack & Specs

- XChaCha20-Poly1305 - AEAD; [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439), [draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03)
- ML-KEM1024-P384 - Asymmetric key establishment; [RFC 10024](https://www.rfc-editor.org/info/rfc10024/#section-7.3), [FIPS-203](https://csrc.nist.gov/pubs/fips/203/final)
- ML-DSA-87 - Digital signatures; [FIPS-204](https://csrc.nist.gov/pubs/fips/204/final)
- Argon2id - Password-based key derivation; [RFC 1906](https://datatracker.ietf.org/doc/html/rfc9106)

Key establishment is composite (hybrid): NIST Category 5 ML-KEM-1024 is combined with classical ECDH P-384, so shared secret stays safe regardless of future developments in the cryptographic world.

### Data integrity

Files encrypted with paslaptis have their own signature—magic bytes—as well as authenticated Poly1305 tags with AAD to ensure byte-for-byte integrity and resistance to tampering. Additionally, when a digital signature is used, ciphertext and the container's metadata are hashed and validated. Decryption aborts cleanly if any part of the data has been altered.

### Supply chain safety

Dependencies are strictly pinned and kept to a minimum to reduce associated risks. Commits are signed with SSH ECSDA P-384 keys.

### Limitations

There are a few technical and user-related implications to keep in mind.

- **Memory handling:** because of how JavaScript engines manage memory, there is no guarantee for zeroizationg of secrets. Paslaptis does everything it can to clear sensitive data from memory footprint, but cannot promise it.
- **Password strength:** Argon2id slows down brute-force attacks, but a weak password remains weak. Use a long, unique passphrase that has at least 50 bits of entropy.
- **Key custody:** lost keys and passwords cannot be recovered. Back up your keys securely.

### Reporting a Vulnerability
 
Please report security issues privately to paslaptis-security.outline756@passinbox.com.

## License

This project is distributed under [GPL-2.0 license](LICENSE).
