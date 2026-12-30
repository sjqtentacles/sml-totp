(* totp.sig

   HOTP (RFC 4226) and TOTP (RFC 6238) one-time passwords in pure Standard ML,
   built on the vendored sml-crypto HMAC (SHA-1/256/512) and sml-base32 for
   decoding shared secrets.

   Keys and secrets are raw byte strings (one `char` per byte, 0-255), matching
   the rest of the sjqtentacles crypto family. Counter and time values use
   `LargeInt.int` because the RFC 6238 vectors (e.g. 20000000000) overflow a
   32-bit `Int` on MLton. *)

signature TOTP =
sig
  (* Hash backing the HMAC. RFC 4226 / RFC 6238 default to SHA-1; SHA-256 and
     SHA-512 are the RFC 6238 variants. *)
  datatype alg = SHA1 | SHA256 | SHA512

  (* Raised by `hotp`, `totp` and `verify` on a parameter outside its range,
     with a message naming it:
       digits   1 to 9 (RFC 4226 requires at least 6)
       counter  0 to 2^64 - 1
       step     at least 1
       time     not before t0 (`totp` only)
       window   at least 0 *)
  exception Invalid of string

  (* hotp {key, counter, digits}: RFC 4226 HOTP value (HMAC-SHA-1) for the
     given 8-byte big-endian `counter`, as a zero-padded `digits`-length
     decimal string. `key` is the raw secret bytes. *)
  val hotp : {key : string, counter : LargeInt.int, digits : int} -> string

  (* totp {secret, time, step, t0, digits, alg}: RFC 6238 TOTP value for Unix
     time `time` (seconds), using time-step `step` seconds, epoch offset `t0`,
     `digits` output length and HMAC algorithm `alg`. `secret` is raw bytes;
     the moving counter is T = floor((time - t0) / step). *)
  val totp :
    { secret : string, time : LargeInt.int, step : int, t0 : int
    , digits : int, alg : alg } -> string

  (* verify {..., token, window}: true iff `token` matches the TOTP value for
     any counter within +/- `window` steps of `time` (steps before `t0`,
     where no code is defined, never match). Each candidate is compared in constant time via Hmac.constantEq. *)
  val verify :
    { secret : string, time : LargeInt.int, token : string, step : int
    , t0 : int, digits : int, alg : alg, window : int } -> bool

  (* Decode a base32-encoded shared secret (RFC 4648 standard alphabet,
     case-insensitive) into its raw bytes; NONE on malformed input. Padding may
     be missing or of any length, and bits left over after the last whole byte
     are ignored, as in many 26-character secrets. *)
  val decodeBase32Secret : string -> string option
end
