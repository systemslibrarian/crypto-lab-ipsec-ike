# IPsec / IKE — Crypto Lab

[Live Demo](https://systemslibrarian.github.io/crypto-lab-ipsec-ike/)

## What It Is

This lab is a bounded, executable IKEv2 and ESP packet-flow lesson. It applies an ordered list of outbound policy rules, constructs a four-message PSK IKEv2 transcript with X25519, derives two unidirectional Child-SA key streams, and protects actual IPv4 bytes with AES-GCM-16/128. The receiver performs SAD lookup, a non-mutating 64-packet replay precheck, authentication, replay-state commit, trailer validation, packet reconstruction, and checksum verification in that order. Separate cases execute transport negotiation, tunnel fallback, protected Child-SA deletion, valid reordering, replay, too-old and invalid-tag handling, and fresh-state Child-SA rekeying. It is deliberately not an interoperable VPN daemon or production credential store.

## When to Use It

- Use it to trace where IPsec policy ends and route selection begins, because the three SPD dispositions and the route are computed separately.
- Use it to inspect IKEv2 and ESP bytes, keys, nonces, AAD and state transitions, because every displayed outcome is derived from the current browser run.
- Use it for testing replay, mode-fallback and Child-SA rekey reasoning, because the negative cases exercise the same packet receiver and state as the honest path.
- Do not use it to protect real traffic or select deployment algorithms, because it is a demo app and does not provide hardened operational controls.

The same in-memory run constructs both peers and all four messages for one fixed algorithm suite. The hashes identify the encoded transcript. Identity and AUTH verification checks the identity payload and the PSK proof. There is no independent receiver for proposal selection or for the Child SA and traffic-selector payloads. The separate ESP receiver does process encoded packets. [IKEv2 exchange and authentication](https://www.rfc-editor.org/rfc/rfc7296.html#section-1.2).

## Declared teaching profile

- IPv4 TEST-NET fixtures; no network packets leave the browser.
- IKEv2 PSK AUTH method 2, Curve25519 Key Exchange Method 31 computed with X25519, PRF_HMAC_SHA2_256 transform 5, and ENCR_AES_GCM_16 transform 20 with a 128-bit key attribute.
- AEAD-only IKE key split: zero-length `SK_ai`/`SK_ar`, 20-byte `SK_ei`/`SK_er` values (16-byte AES key plus four-byte salt).
- Initial Child SA established inside IKE_AUTH with no KE or INTEG transform; `KEYMAT = prf+(SK_d, Ni | Nr)`.
- ESP transform 20, sequence-numbers transform 0, a 16-byte tag, minimal default padding, and a 64-packet replay window.
- Separate per-direction IKE IV allocators and ESP sequence/IV allocators burn state before AEAD and cache exact successful IKE retransmissions.

Fresh learner runs generate new X25519 private scalars, nonces, IKE SPIs, Child-SA SPIs and a binary teaching PSK with Web Crypto. The “Load fixed evidence” control is the only deterministic application seam. It pins published RFC 8031 X25519 inputs plus project-owned IKE and ESP transcript oracles independently recomputed with Node’s cryptographic implementation in tests.

## Challenge: The Replay Window

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-ipsec-ike/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives                                                                                                               | It must return                                                                       |
| ---------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| the size of the replay window, and ten packets in the order of arrival, each with its sequence number and whether its tag is valid | a list of ten answers: `True` if the receiver accepts the packet, and `False` if not |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then seals real ESP packets under a fresh key and gives them to `receiveEspPacket`, the receiver of exhibit 06.

| Program                                                    | Predicted wins | Why                                                                            |
| ---------------------------------------------------------- | -------------- | ------------------------------------------------------------------------------ |
| The worked solution                                        | every game     | It remembers the accepted numbers and moves the window only after a valid tag. |
| The starter, which answers `False` for everything          | none           | In every game at least three packets are accepted.                             |
| A program that moves the window before it looks at the tag | none           | In every game it would then reject at least one good packet.                   |
| The best guess without the facts                           | 1 in 882       | The answers are drawn first, and the 882 possible lists are equally likely.    |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about one receiver with one security association. It says nothing about rekeying or about a lookup that fails.

The rules of the game are in `src/challenge/replay-window.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `ipsec-ike-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Python has no AES of its own, so the kit seals the packets with HMAC-SHA-256. Its source is in [`python/`](python/), with its own [README](python/README.md).

## Run locally

Requires Node.js 22.13.x, an even-numbered Node.js release from 24 onward, or Node.js 26+.

```sh
npm ci
npm run dev
```

The complete local gate is:

```sh
npm run format:check
npm run typecheck
npm run lint
npm run test:coverage
npm run build
npm run test:e2e
npm run test:mutations
```

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 15 tests of the Python kit, which run with `npm test` and `npm run test:coverage` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

## Security boundaries

The lesson excludes certificates, EAP, IPv6, NAT traversal, fragmentation, MOBIKE, multiple proposals, AH, multicast, traffic-flow-confidentiality padding, extended sequence numbers, kernel routing and production secret storage. Its sequence-derived ESP explicit IV is a declared uniqueness construction for this profile, not an IKE-negotiated universal algorithm. Its hand-written BigInt X25519 ladder is testable teaching arithmetic, not constant-time production code. Rejecting an all-zero X25519 shared result is the demo’s optional RFC 7748 local policy; it is not presented as an RFC 8031 MUST. Registered algorithm requirement levels describe implementation support and are not universal deployment recommendations.

See [the implementation brief](docs/e-k-03-brief.md) for exact source sections, wire choices, vector provenance and retained limits.

## Primary references

- [RFC 4301 — Security Architecture for IP](https://www.rfc-editor.org/rfc/rfc4301.html)
- [RFC 4303 — Encapsulating Security Payload](https://www.rfc-editor.org/rfc/rfc4303.html)
- [RFC 4106 — AES-GCM for ESP](https://www.rfc-editor.org/rfc/rfc4106.html)
- [RFC 5282 — AEAD algorithms for IKEv2](https://www.rfc-editor.org/rfc/rfc5282.html)
- [RFC 7296 — IKEv2](https://www.rfc-editor.org/rfc/rfc7296.html)
- [RFC 7748 — X25519 and X448](https://www.rfc-editor.org/rfc/rfc7748.html)
- [RFC 8031 — Curve25519 and Curve448 for IKEv2](https://www.rfc-editor.org/rfc/rfc8031.html)
- [RFC 8221 — ESP and AH algorithm requirements](https://www.rfc-editor.org/rfc/rfc8221.html)
- [RFC 8247 — IKEv2 algorithm requirements](https://www.rfc-editor.org/rfc/rfc8247.html)
- [RFC 9370 — IKEv2 key-exchange terminology](https://www.rfc-editor.org/rfc/rfc9370.html)
- [RFC 9827 — IKEv2 sequence-number transform terminology](https://www.rfc-editor.org/rfc/rfc9827.html)
- [IANA IKEv2 Parameters](https://www.iana.org/assignments/ikev2-parameters/ikev2-parameters.xhtml)

## License

[MIT](LICENSE)

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **IKEv2 specification.** C. Kaufman, P. Hoffman, Y. Nir, P. Eronen, T. Kivinen. Internet Key Exchange Protocol Version 2 (IKEv2). RFC 7296, 2014. [doi:10.17487/RFC7296](https://doi.org/10.17487/RFC7296). The protocol specification for the key-establishment exchange.
- **Origin of IKE's sign-and-MAC authentication.** Hugo Krawczyk. SIGMA: The ‘SIGn-and-MAc’ Approach to Authenticated Diffie-Hellman and Its Use in the IKE Protocols. Advances in Cryptology – CRYPTO 2003, Springer, 2003, pp. 400–425. [doi:10.1007/978-3-540-45146-4_24](https://doi.org/10.1007/978-3-540-45146-4_24). Presents SIGMA, the sign-and-MAC approach to authenticated Diffie-Hellman, and its use in the IKE protocols. Exhibit 02 shows the PSK form of that binding: each AUTH payload covers the sender’s own first message, the other side’s nonce and a PRF of the sender’s identity under a key derived from the X25519 exchange, with a PSK-keyed PRF where a signature would be.
- **Attacks on IKE authentication, including offline PSK guessing.** Dennis Felsch, Martin Grothe, Jörg Schwenk, Adam Czubak, Marcin Szymanek. The Dangers of Key Reuse: Practical Attacks on IPsec IKE. 27th USENIX Security Symposium, 2018, pp. 567–583. [USENIX Security 2018 paper (PDF)](https://www.usenix.org/system/files/conference/usenixsecurity18/sec18-felsch.pdf). Shows that reusing one key pair across IKE versions and modes allows cross-protocol authentication bypasses: a Bleichenbacher oracle in an IKEv1 mode breaks its RSA-encrypted-nonce authentication and RSA-signature authentication in both IKEv1 and IKEv2. It also describes an offline dictionary attack on the PSK-based modes, which is why Exhibit 02’s PSK AUTH is only as strong as the key behind it: fresh runs here use a random 32-byte PSK, and the run controls warn that a human-chosen password of 16 bytes can still be predictable.
- **IPsec architecture.** S. Kent, K. Seo. Security Architecture for the Internet Protocol. RFC 4301, 2005. [doi:10.17487/RFC4301](https://doi.org/10.17487/RFC4301). The architecture reference for policy processing and security associations.
- **AES-GCM for ESP.** J. Viega, D. McGrew. The Use of Galois/Counter Mode (GCM) in IPsec Encapsulating Security Payload (ESP). RFC 4106, 2005. [doi:10.17487/RFC4106](https://doi.org/10.17487/RFC4106). The published encryption profile for the ESP record component.
- **Attack on ESP without integrity protection.** Jean Paul Degabriele, Kenneth G. Paterson. Attacking the IPsec Standards in Encryption-only Configurations. 2007 IEEE Symposium on Security and Privacy (SP ’07), IEEE, 2007, pp. 335–349. [doi:10.1109/sp.2007.8](https://doi.org/10.1109/sp.2007.8). Describes efficient ciphertext-only attacks that break any RFC-compliant IPsec implementation using encryption-only ESP in tunnel mode, needing only to eavesdrop on ESP traffic and inject packets. This lab’s ESP uses AES-GCM instead (Exhibit 05), so every packet is authenticated, and Exhibit 06’s receiver rejects the modified packet at the authentication stage, before it commits replay state or reads the trailer.
- **GCM authenticated-encryption construction.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). The defining GCM construction behind the lab’s ESP encryption and authentication. RFC 4106 separately supplies the IPsec nonce and packet profile; this generic mode specification does not replace that profile.
- **X25519 key-agreement function.** A. Langley, M. Hamburg, S. Turner. Elliptic Curves for Security. RFC 7748, RFC Editor, 2016. [doi:10.17487/RFC7748](https://doi.org/10.17487/RFC7748). Specifies the X25519 function used by this lab’s bounded IKEv2 exchange. This is a component reference; the negotiated protocol and key schedule remain governed by IKEv2.
- **HMAC authentication construction.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, RFC Editor, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). Defines the HMAC construction instantiated with SHA-256 for the lab’s PRF and authentication calculations. IKEv2’s PRF+ schedule is specified by RFC 7296; it is separate from HKDF. The RFC’s historical hash examples are not the lab’s SHA-256 choice.
- **AES block-cipher component.** National Institute of Standards and Technology (US). Advanced Encryption Standard (AES). FIPS 197, updated edition, NIST, 2023. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). Defines AES-128, the block-cipher component of this lab’s AES-GCM-16/128 ESP suite. The GCM mode and the ESP packet profile are separate references above.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Noise Pipe](https://systemslibrarian.github.io/crypto-lab-noise-pipe/)
- [TLS Handshake](https://systemslibrarian.github.io/crypto-lab-tls-handshake/)
- [SSH Handshake](https://systemslibrarian.github.io/crypto-lab-ssh-handshake/)
- [AKE Ladder](https://systemslibrarian.github.io/crypto-lab-ake-ladder/)
- [Nonce Collision](https://systemslibrarian.github.io/crypto-lab-nonce-collision/)
- [QUIC Packet](https://systemslibrarian.github.io/crypto-lab-quic-packet/)

<!-- END GENERATED RELATED DEMOS -->
