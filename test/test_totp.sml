(* test_totp.sml -- RFC 6238 Appendix B TOTP vectors, all three algorithms. *)

structure TotpTests =
struct
  open Support

  fun gen secret time alg =
    T.totp { secret = secret, time = time, step = 30, t0 = 0
           , digits = 8, alg = alg }

  fun run () =
    ( Harness.section "TOTP (RFC 6238 Appendix B)"
    ; List.app
        (fn (time, s1, s256, s512) =>
           let val ts = LargeInt.toString time in
             ( Harness.checkString ("TOTP SHA1   t=" ^ ts)
                 (s1,   gen seedSha1   time T.SHA1)
             ; Harness.checkString ("TOTP SHA256 t=" ^ ts)
                 (s256, gen seedSha256 time T.SHA256)
             ; Harness.checkString ("TOTP SHA512 t=" ^ ts)
                 (s512, gen seedSha512 time T.SHA512) )
           end)
        totpVectors )
end
