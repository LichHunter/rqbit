# librqbit-mse

Message Stream Encryption (MSE, also called protocol encryption or PE) for BitTorrent peer
connections, as used by rqbit: a Diffie-Hellman key exchange, and RC4 (or plain data) after it.

It is **obfuscation, not security**: the group is 768 bits, the cipher is RC4 and nobody is
authenticated. It makes a connection's bytes look random to a filter that looks for the BitTorrent
handshake, and it lets rqbit talk to peers that insist on it.

The crate has no knowledge of torrents, sessions or policy: the handshake (`initiate`, `receive`)
works on any reader and writer, and `stream` has the wrappers that encrypt and decrypt what is
read and written afterwards.

`tests/reference_vectors.py` is an independent implementation of the exchange (Python) that
produced the byte-exact vectors the tests compare the wire with.
