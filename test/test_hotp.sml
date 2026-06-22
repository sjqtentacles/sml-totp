(* test_hotp.sml -- RFC 4226 Appendix D HOTP vectors. *)

structure HotpTests =
struct
  open Support

  fun run () =
    ( Harness.section "HOTP (RFC 4226 Appendix D)"
    ; List.app
        (fn (counter, expected) =>
           Harness.checkString
             ("HOTP counter=" ^ LargeInt.toString counter)
             (expected,
              T.hotp {key = hotpKey, counter = counter, digits = 6}))
        hotpVectors )
end
