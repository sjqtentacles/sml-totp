(* sml-totp demo: take a base32 shared secret (the form an authenticator app
   shows you), decode it, and derive RFC 6238 TOTP codes at a fixed timestamp -
   then show the leading RFC 4226 HOTP codes for the canonical test secret.
   Output is printed and fully deterministic. *)

fun line s = print (s ^ "\n")

val () = line "sml-totp demo"
val () = line "============="

(* A base32-encoded shared secret (RFC 4648 standard alphabet). *)
val secretB32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
val secret =
  case Totp.decodeBase32Secret secretB32 of
    SOME s => s
  | NONE => raise Fail "bad base32 secret"

val time = 1234567890  (* fixed Unix timestamp, RFC 6238 sample *)

fun at alg digits =
  Totp.totp { secret = secret, time = time, step = 30, t0 = 0
            , digits = digits, alg = alg }

val code6 = at Totp.SHA1 6

val () = line ("base32 secret   : " ^ secretB32)
val () = line ("unix time       : " ^ LargeInt.toString time)
val () = line ("TOTP SHA1  (6)  : " ^ code6)
val () = line ("TOTP SHA256 (8) : " ^ at Totp.SHA256 8)
val () = line ("TOTP SHA512 (8) : " ^ at Totp.SHA512 8)
val () =
  line ("verify (+/-1)   : " ^
        Bool.toString
          (Totp.verify { secret = secret, time = time, token = code6
                       , step = 30, t0 = 0, digits = 6, alg = Totp.SHA1
                       , window = 1 }))

val () = line ""
val () = line "RFC 4226 HOTP (secret \"12345678901234567890\", 6 digits):"
val () =
  List.app
    (fn c =>
       line ("  counter " ^ LargeInt.toString c ^ " -> "
             ^ Totp.hotp {key = "12345678901234567890", counter = c, digits = 6}))
    [0, 1, 2, 3, 4]
