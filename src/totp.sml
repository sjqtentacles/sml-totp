(* totp.sml -- HOTP (RFC 4226) and TOTP (RFC 6238).

   The moving factor (HOTP counter / TOTP time step) is an 8-byte big-endian
   integer fed to HMAC; the MAC is reduced to a decimal token by RFC 4226's
   dynamic-truncation procedure. Counter / time arithmetic is done in
   LargeInt.int so the RFC 6238 vectors (e.g. 20000000000) do not overflow a
   32-bit Int on MLton. *)

structure Totp :> TOTP =
struct
  datatype alg = SHA1 | SHA256 | SHA512

  (* 8-byte big-endian encoding of a (non-negative) counter. *)
  fun counterBytes (c : LargeInt.int) =
    let
      val radix = LargeInt.fromInt 256
      fun loop 0 _ acc = acc
        | loop n v acc =
            loop (n - 1) (LargeInt.div (v, radix))
              (Char.chr (LargeInt.toInt (LargeInt.mod (v, radix))) :: acc)
    in
      String.implode (loop 8 c [])
    end

  (* 10^digits; for the supported digit counts (<= 9) this stays within the
     32-bit Int range. *)
  fun pow10 0 = 1
    | pow10 n = 10 * pow10 (n - 1)

  fun padLeft digits n =
    let val s = Int.toString n
    in
      if String.size s >= digits then s
      else
        String.implode (List.tabulate (digits - String.size s, fn _ => #"0"))
        ^ s
    end

  (* RFC 4226 section 5.3 dynamic truncation -> zero-padded decimal string. *)
  fun truncate digits (mac : string) =
    let
      val n = String.size mac
      fun b i = Word.fromInt (Char.ord (String.sub (mac, i)))
      val offset = Word.toInt (Word.andb (b (n - 1), 0wxf))
      val code =
        Word.orb
          (Word.<< (Word.andb (b offset, 0wx7f), 0w24),
           Word.orb
             (Word.<< (b (offset + 1), 0w16),
              Word.orb (Word.<< (b (offset + 2), 0w8), b (offset + 3))))
    in
      padLeft digits (Word.toInt code mod pow10 digits)
    end

  fun hmacFor SHA1   = Hmac.hmacSha1
    | hmacFor SHA256 = Hmac.hmacSha256
    | hmacFor SHA512 = Hmac.hmacSha512

  fun hotp {key, counter, digits} =
    truncate digits (Hmac.hmacSha1 key (counterBytes counter))

  fun counterOf {time, step, t0} =
    LargeInt.div (time - LargeInt.fromInt t0, LargeInt.fromInt step)

  fun token alg secret digits counter =
    truncate digits ((hmacFor alg) secret (counterBytes counter))

  fun totp {secret, time, step, t0, digits, alg} =
    token alg secret digits (counterOf {time = time, step = step, t0 = t0})

  fun verify {secret, time, token = tok, step, t0, digits, alg, window} =
    let
      val base = counterOf {time = time, step = step, t0 = t0}
      fun candidate off =
        Hmac.constantEq tok (token alg secret digits (base + LargeInt.fromInt off))
      fun loop i =
        if i > window then false
        else if candidate (~i) then true
        else if i > 0 andalso candidate i then true
        else loop (i + 1)
    in
      loop 0
    end

  fun decodeBase32Secret s = Base32.decode s
end
