# sml-totp

[![CI](https://github.com/sjqtentacles/sml-totp/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-totp/actions/workflows/ci.yml)

[HOTP](https://www.rfc-editor.org/rfc/rfc4226) (RFC 4226) and
[TOTP](https://www.rfc-editor.org/rfc/rfc6238) (RFC 6238) one-time passwords in
pure Standard ML — the algorithms behind every authenticator-app "6-digit
code" and hardware 2FA token. HMAC is supplied by the vendored
[`sml-crypto`](https://github.com/sjqtentacles/sml-crypto)
(SHA-1/256/512 via [`sml-codec`](https://github.com/sjqtentacles/sml-codec)),
and shared secrets are decoded with
[`sml-base32`](https://github.com/sjqtentacles/sml-base32). No FFI, no external
dependencies, and **deterministic**, byte-identically under both
[MLton](http://mlton.org/) and [Poly/ML](https://www.polyml.org/).

## Status

- 90 assertions, green on MLton and Poly/ML.
- Basis-library only; deterministic across compilers.
- Vendors `sml-crypto` + `sml-codec` + `sml-base32` (Layout B), so the repo
  builds standalone.
- Validated against the **official RFC vectors**:
  - RFC 4226 Appendix D — all 10 HOTP codes for secret
    `"12345678901234567890"`, counters 0–9.
  - RFC 6238 Appendix B — the full TOTP table (8 digits, 30-second step) for
    **SHA-1, SHA-256 and SHA-512** at timestamps 59, 1111111109, 1111111111,
    1234567890, 2000000000 and 20000000000.
- Counter / time arithmetic uses `LargeInt.int`, so the `20000000000` vector
  does not overflow a 32-bit `Int` on MLton.

## Install

With [`smlpkg`](https://github.com/diku-dk/smlpkg):

```
smlpkg add github.com/sjqtentacles/sml-totp
smlpkg sync
```

Include the MLB from your own (it pulls in the vendored `sml-crypto` +
`sml-codec` + `sml-base32`):

```
local
  $(SML_LIB)/basis/basis.mlb
  lib/github.com/sjqtentacles/sml-totp/... (via smlpkg)
in
  ...
end
```

This brings `structure Totp` (and the vendored crypto/codec/base32 structures)
into scope.

## Quick start

```sml
(* keys and secrets are raw byte strings: one char per byte, 0-255 *)

(* RFC 4226 HOTP (HMAC-SHA-1), 6 digits *)
val code = Totp.hotp {key = "12345678901234567890", counter = 0, digits = 6}
(* "755224" *)

(* a base32 secret, as shown by an authenticator app *)
val SOME secret = Totp.decodeBase32Secret "JBSWY3DPEHPK3PXP"

(* RFC 6238 TOTP at a Unix timestamp (seconds) *)
val token = Totp.totp
  { secret = secret, time = 1234567890, step = 30, t0 = 0
  , digits = 6, alg = Totp.SHA1 }

(* constant-time verification, tolerating +/- 1 step of clock drift *)
val ok = Totp.verify
  { secret = secret, time = 1234567890, token = token, step = 30
  , t0 = 0, digits = 6, alg = Totp.SHA1, window = 1 }
```

## Demo

`make example` runs [`examples/demo.sml`](examples/demo.sml):

```
sml-totp demo
=============
base32 secret   : GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
unix time       : 1234567890
TOTP SHA1  (6)  : 005924
TOTP SHA256 (8) : 42829826
TOTP SHA512 (8) : 76671578
verify (+/-1)   : true

RFC 4226 HOTP (secret "12345678901234567890", 6 digits):
  counter 0 -> 755224
  counter 1 -> 287082
  counter 2 -> 359152
  counter 3 -> 969429
  counter 4 -> 338314
```

## API

```sml
datatype alg = SHA1 | SHA256 | SHA512

exception Invalid of string

val hotp : {key : string, counter : LargeInt.int, digits : int} -> string

val totp :
  { secret : string, time : LargeInt.int, step : int, t0 : int
  , digits : int, alg : alg } -> string

val verify :
  { secret : string, time : LargeInt.int, token : string, step : int
  , t0 : int, digits : int, alg : alg, window : int } -> bool

val decodeBase32Secret : string -> string option
```

| Function | Behavior |
| --- | --- |
| `hotp {key, counter, digits}` | RFC 4226 HOTP (HMAC-SHA-1) for an 8-byte big-endian `counter`, as a zero-padded `digits`-length decimal string |
| `totp {secret, time, step, t0, digits, alg}` | RFC 6238 TOTP for Unix time `time`; moving counter `T = floor((time - t0) / step)`, HMAC algorithm `alg` |
| `verify {…, token, window}` | `true` iff `token` matches any code within `±window` steps of `time`; each candidate is compared with `Hmac.constantEq` |
| `decodeBase32Secret s` | decode an RFC 4648 standard base32 secret (case-insensitive) to raw bytes; padding is optional and leftover bits after the last whole byte are ignored; `NONE` on malformed input |

`hotp`, `totp` and `verify` raise `Invalid` when a parameter is out of range:
`digits` must be 1 to 9 (RFC 4226 requires at least 6, so use fewer only for
systems that already do), `counter` 0 to 2^64 - 1, `step` at least 1, and
`window` at least 0. `totp` also raises it when `time` is before `t0`; `verify`
instead skips the steps of its window that fall before `t0`.

### Conventions

- **Bytes as `string`.** Keys, secrets and HMAC outputs are raw byte strings
  (one char per byte, 0–255), matching the rest of the sjqtentacles
  crypto/codec family.
- **Big-endian counter.** The moving factor is encoded as an 8-byte big-endian
  integer, then run through HMAC; the MAC is reduced to a code via RFC 4226's
  dynamic-truncation procedure (offset = low nibble of the last byte, 31-bit
  value, modulo `10^digits`).
- **`LargeInt` time.** `time`, `t0`-adjusted counters and step math are done in
  `LargeInt.int` because timestamps such as `20000000000` overflow a 32-bit
  `Int` (MLton's default).
- **Constant-time verify.** Each candidate within the window is compared to the
  presented token with `Hmac.constantEq`, whose running time depends only on
  the common length, not on where the first mismatch is.

## Build & test

```
make test        # MLton
make test-poly   # Poly/ML
make all-tests   # both
make example     # build + run examples/demo.sml
make clean
```

## License

MIT — see [LICENSE](LICENSE).
