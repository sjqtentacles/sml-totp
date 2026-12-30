(* test_verify.sml -- base32 secret decoding, windowed verification, and
   constant-time accept/reject. *)

structure VerifyTests =
struct
  open Support

  (* base32 form of the SHA-1 seed (RFC 4648 standard alphabet). *)
  val seedSha1B32 = Base32.encode seedSha1

  fun totp59 secret =
    T.totp { secret = secret, time = 59, step = 30, t0 = 0
           , digits = 8, alg = T.SHA1 }

  fun verify time token window =
    T.verify { secret = seedSha1, time = time, token = token, step = 30
             , t0 = 0, digits = 8, alg = T.SHA1, window = window }

  fun hotp counter digits =
    T.hotp { key = seedSha1, counter = counter, digits = digits }

  fun totp time step t0 digits =
    T.totp { secret = seedSha1, time = time, step = step, t0 = t0
           , digits = digits, alg = T.SHA1 }

  fun verifyWith time step t0 digits token window =
    T.verify { secret = seedSha1, time = time, token = token, step = step
             , t0 = t0, digits = digits, alg = T.SHA1, window = window }

  fun checkInvalid name thunk =
    Harness.check (name ^ " raises Invalid")
      ((ignore (thunk ()); false) handle T.Invalid _ => true | _ => false)

  fun run () =
    ( Harness.section "base32 secret decoding + verification"

    (* RFC 4648 standard decode vector. *)
    ; checkOpt "decodeBase32Secret \"MZXW6YTBOI======\" = foobar"
        (SOME "foobar", T.decodeBase32Secret "MZXW6YTBOI======")

    (* round-trip a base32-encoded secret. *)
    ; checkOpt "decodeBase32Secret round-trips the SHA-1 seed"
        (SOME seedSha1, T.decodeBase32Secret seedSha1B32)

    (* malformed base32 -> NONE. *)
    ; checkOpt "decodeBase32Secret rejects malformed input"
        (NONE, T.decodeBase32Secret "MZXW6YTBOI=1======")

    (* a decoded base32 secret feeds straight into TOTP (RFC 6238 t=59). *)
    ; Harness.checkString "TOTP from base32-decoded secret (t=59)"
        ("94287082",
         case T.decodeBase32Secret seedSha1B32 of
           SOME s => totp59 s
         | NONE => "decode-failed")

    (* 26 characters hold 130 bits: 16 bytes and 2 bits to spare, here not zero.
       Expected codes from Python's base64 and hmac. *)
    ; List.app
        (fn (b32, sha1, sha256, first) =>
           let
             fun code (time, digits, alg) =
               case T.decodeBase32Secret b32 of
                 SOME s => T.totp { secret = s, time = time, step = 30, t0 = 0
                                  , digits = digits, alg = alg }
               | NONE => "decode-failed"
           in
             Harness.checkInt (b32 ^ " is 16 bytes")
               (16, case T.decodeBase32Secret b32 of SOME s => String.size s | NONE => ~1);
             Harness.checkString (b32 ^ " SHA-1") (sha1, code (1111111109, 6, T.SHA1));
             Harness.checkString (b32 ^ " SHA-256") (sha256, code (1111111109, 8, T.SHA256));
             Harness.checkString (b32 ^ " counter 0") (first, code (0, 6, T.SHA1))
           end)
        [ ("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "349978", "60769410", "679988")
        , ("JBSWY3DPEHPK3PXPJBSWY3DPE7", "896111", "14678398", "284429")
        , ("k7mzq2xw4rtn6plhv3jyb5dgcf", "574391", "76938183", "542742") ]
    ; checkOpt "decodeBase32Secret still rejects an impossible length"
        (NONE, T.decodeBase32Secret "ABCDEFGHIJKLMNOPQRSTUVWXY")

    (* exact-step verification succeeds. *)
    ; Harness.checkBool "verify exact token (window 0)"
        (true, verify 59 "94287082" 0)

    (* a previous-step token is accepted within +/- 1, rejected at window 0. *)
    ; let val prev = T.totp { secret = seedSha1, time = 29, step = 30, t0 = 0
                            , digits = 8, alg = T.SHA1 } in
        ( Harness.checkBool "verify previous-step token within window 1"
            (true, verify 59 prev 1)
        ; Harness.checkBool "verify previous-step token rejected at window 0"
            (false, verify 59 prev 0) )
      end

    (* constant-time accept / reject. *)
    ; Harness.checkBool "constant-time verify accepts correct token"
        (true, verify 59 "94287082" 1)
    ; Harness.checkBool "constant-time verify rejects wrong token"
        (false, verify 59 "00000000" 1)

    ; Harness.section "parameter ranges"
    ; List.app
        (fn digits =>
           ( checkInvalid ("hotp digits = " ^ Int.toString digits)
               (fn () => hotp 0 digits)
           ; checkInvalid ("totp digits = " ^ Int.toString digits)
               (fn () => totp 59 30 0 digits)
           ; checkInvalid ("verify digits = " ^ Int.toString digits)
               (fn () => verifyWith 59 30 0 digits "94287082" 1) ))
        [~1, 0, 10]
    (* RFC 4226 Appendix D, count 0: the truncated value is 1284755224. *)
    ; Harness.checkString "hotp digits = 6" ("755224", hotp 0 6)
    ; List.app
        (fn (digits, code) =>
           ( Harness.checkString ("hotp digits = " ^ Int.toString digits)
               (code, hotp 0 digits)
           ; Harness.checkBool ("verify digits = " ^ Int.toString digits)
               (true, verifyWith 0 30 0 digits code 0) ))
        [(1, "4"), (2, "24"), (3, "224"), (4, "5224"), (5, "55224")]
    ; Harness.checkString "hotp digits = 9" ("284755224", hotp 0 9)

    ; List.app
        (fn step =>
           ( checkInvalid ("totp step = " ^ Int.toString step)
               (fn () => totp 59 step 0 8)
           ; checkInvalid ("verify step = " ^ Int.toString step)
               (fn () => verifyWith 59 step 0 8 "94287082" 1) ))
        [0, ~30]
    ; Harness.checkString "totp step = 1 uses counter = time"
        (hotp 59 8, totp 59 1 0 8)
    ; checkInvalid "verify window = ~1" (fn () => verify 59 "94287082" ~1)

    ; checkInvalid "hotp counter = ~1" (fn () => hotp ~1 6)
    ; checkInvalid "hotp counter = 2^64" (fn () => hotp 18446744073709551616 6)
    ; Harness.checkInt "hotp counter = 2^64 - 1 is accepted"
        (6, String.size (hotp 18446744073709551615 6))
    ; checkInvalid "totp counter = 2^64"
        (fn () => totp 18446744073709551616 1 0 8)

    ; checkInvalid "totp time < t0" (fn () => totp ~1 30 0 8)
    ; checkInvalid "totp time < t0 (t0 = 100)" (fn () => totp 99 30 100 8)
    ; Harness.checkString "totp time = t0 is counter 0"
        (hotp 0 8, totp 100 30 100 8)
    ; Harness.checkString "totp negative t0 is allowed"
        (hotp 1 8, totp 0 30 ~30 8)
    ; Harness.checkBool "verify just before t0 reaches counter 0"
        (true, verify ~1 (hotp 0 8) 1)
    ; Harness.checkBool "verify before t0 with too small a window"
        (false, verify ~31 (hotp 0 8) 1)
    ; Harness.checkBool "verify before t0 does not match counter 2^64 - 1"
        (false, verify ~1 (hotp 18446744073709551615 8) 1)
    (* At counter 0 the candidate one step back would be counter ~1, which
       used to alias 2^64 - 1. *)
    ; Harness.checkBool "verify never matches a step before t0"
        (false, verify 0 (hotp 18446744073709551615 8) 1)
    ; Harness.checkBool "verify at counter 0 still looks ahead"
        (true, verify 0 (hotp 1 8) 1) )
end
