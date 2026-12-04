# olca-license v1

> **DRAFT – requirements phase.** Nothing here is final.

## v0 in short

![v0 design](docs/olca-license-v0.png)

- **Licensor side:** a Certificate Signing Request (CSR) is created with user information and a private key, signed by a CA created with a Root CA, giving the **license**. The library **indices** are encrypted with the user's (hashed) credentials and signed. The rest of the library is unchanged.
- **User side (offline, in openLCA):** the license is verified with the public key, the credentials are checked, and the indices are decrypted.

## Problems with v0

- MAC address binding is not implemented. It was decided to do this at a later stage as this is not a reliable identifiers of a computer.
- Users license their own libraries (e.g. for a usage period), so the CA must be shared internally. This goes beyond the intended scope.
- No third-party verification: openLCA is a desktop app without internet connection, so all checks are local and weak.
- Too complicated.

## Requirements

1. Encrypt the library **index file only**, so that users without credentials cannot read the library or use it in a calculation.
2. A library can have a **usage period**.
3. **Anybody** can license a library, without a shared CA (e.g. via a web server).
4. The user is **authenticated before** the encrypted files are decrypted (possibly via a web server) and only need to do it once.
5. Simpler than v0.

## Open questions

- How is the usage period enforced, given the local clock can be changed?
- Where does the decryption key come from (user credentials, or issued by the server after authentication)?
