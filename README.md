# Attestation Policy Lab

A lightweight local WebAuthn registration test site for the KeySieve T01–T20
virtual authenticator fixtures.

The server does not create accounts, save credentials, or implement login. It
keeps only a one-time challenge and the selected policy in memory for five
minutes. A completed ceremony is discarded immediately after verification.

## Requirements

- Node.js 18 or newer
- A browser with WebAuthn support
- KeySieve or an external FIDO2 security key

## Run

```bash
npm install
npm start
```

Open <http://localhost:3000>.

Environment variables:

```bash
HOST=127.0.0.1
PORT=3000
RP_ID=localhost
ORIGIN=http://localhost:3000
```

`ORIGIN` must exactly match the URL used in the browser. WebAuthn permits HTTP
for localhost; use HTTPS for non-localhost hosts.

## Policy controls

The left panel enables or disables T01–T20 checks independently. The strict,
core, and permissive presets are only starting points. Ceremony binding checks
(challenge, origin, RP ID hash, user presence, and credential ID) are always
enforced and cannot be disabled.

The result report distinguishes:

- **Enforced:** a failed check rejects the registration.
- **Observed:** the check is reported but does not affect the decision.

The registration form also controls WebAuthn `userVerification`:

- **Discouraged:** no PIN; use this for the KeySieve attestation fixtures.
- **Preferred:** let the browser/authenticator decide.
- **Required:** require PIN/biometric UV and enforce the UV flag server-side; use
  this for the genuine physical-key positive control.

The bundled metadata fixture contains every AAGUID entry currently in FIDO MDS
serial 303, their deduplicated trust roots and status reports. It keeps the tool
offline and avoids repeated MDS downloads. T02 therefore accepts any
MDS-registered FIDO2 authenticator rather than a specific vendor.

T17 is disabled by default because certificate revocation requires a controlled
CRL or OCSP source. Enabling it intentionally rejects every registration until
such a fixture is implemented.

## Tests

```bash
npm test
```
