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
        (false, verify 59 "00000000" 1) )
end
