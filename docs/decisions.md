# Why Inkless works this way

These notes explain what we chose and what changed later. For instructions you can use today, see [production setup](production.md) or [connect your app](integration.md).

## Documents and signatures

- [How Inkless signs a PDF and checks the result](adr/0001-pdf-signing-and-validation.md)
- [Why the PDF and evidence have separate timestamps](adr/0002-pades-level.md)
- [How the PDF seal meets PAdES baseline B-T](adr/0007-strict-pades.md)
- [Why signers can draw a signature](adr/0012-printed-signatures.md)

## Keys and timestamps

- [Why the first design used two signing keys](adr/0003-key-types.md)
- [How a verifier knows which keys to trust](adr/0004-jose-jcs-and-key-list.md)
- [How Inkless checks a timestamp](adr/0005-timestamps.md)
- [Why one service key signs both files](adr/0008-one-kms-key.md)
- [How Inkless chooses a signing key provider](adr/0011-key-providers.md)

## The app and server

- [Why the signing page opens the full PDF](adr/0006-ceremony.md)
- [Why Inkless starts with SQLite](adr/0009-storage-drivers.md)
- [Why Inkless uses environment variables](adr/0010-configuration.md)
