(* support.sml -- shared helpers + the official RFC test vectors.

   HOTP vectors are RFC 4226 Appendix D (secret "12345678901234567890",
   counters 0..9, 6 digits, HMAC-SHA-1). TOTP vectors are RFC 6238 Appendix B
   (8 digits, 30-second step, T0 = 0) for the three algorithms, each with its
   own ASCII-digit seed:

     SHA1   : "12345678901234567890"                             (20 bytes)
     SHA256 : "12345678901234567890123456789012"                 (32 bytes)
     SHA512 : "1234567890123456789012345678901234567890..."      (64 bytes)

   The SHA-256 / SHA-512 seeds are the 20-byte SHA-1 seed extended by repeating
   the ASCII digits "1234567890" out to the hash's key length, exactly as the
   RFC 6238 reference Java code does. *)

structure Support =
struct
  structure T = Totp

  (* RFC 4226 Appendix D: shared secret. *)
  val hotpKey = "12345678901234567890"

  (* RFC 6238 Appendix B seeds (ASCII digits). *)
  val seedSha1   = "12345678901234567890"
  val seedSha256 = "12345678901234567890123456789012"
  val seedSha512 =
    "1234567890123456789012345678901234567890123456789012345678901234"

  (* RFC 4226 Appendix D: (counter, 6-digit HOTP). *)
  val hotpVectors : (LargeInt.int * string) list =
    [ (0, "755224")
    , (1, "287082")
    , (2, "359152")
    , (3, "969429")
    , (4, "338314")
    , (5, "254676")
    , (6, "287922")
    , (7, "162583")
    , (8, "399871")
    , (9, "520489") ]

  (* RFC 6238 Appendix B: (time, SHA1, SHA256, SHA512), 8 digits. *)
  val totpVectors : (LargeInt.int * string * string * string) list =
    [ (         59, "94287082", "46119246", "90693936")
    , ( 1111111109, "07081804", "68084774", "25091201")
    , ( 1111111111, "14050471", "67062674", "99943326")
    , ( 1234567890, "89005924", "91819424", "93441116")
    , ( 2000000000, "69279037", "90698825", "38618901")
    , (20000000000, "65353130", "77737706", "47863826") ]

  fun optStr NONE = "NONE"
    | optStr (SOME s) = "SOME " ^ s

  fun checkOpt name (expected, actual) =
    Harness.checkString name (optStr expected, optStr actual)
end
