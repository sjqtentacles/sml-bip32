(* test_derivation.sml -- properties of the derivation primitives:
   ckdPriv vs derivePath, hardened-index handling, neuter/address shape,
   the raw/hex seed equivalence, and path-parsing errors. *)

structure DerivationTests =
struct
  open Support

  val hardened : Word32.word = 0wx80000000

  fun run () =
    let
      val () = Harness.section "masterFromSeed: raw vs hex"
      val seedHex = #seed tv1
      val mRaw = B.masterFromSeed (hex seedHex)
      val mHex = B.masterFromSeedHex seedHex
      val () =
        Harness.checkString "raw seed == hex seed (xprv)"
          (B.xprvToBase58 mHex, B.xprvToBase58 mRaw)

      val () = Harness.section "derivePath m == master"
      val () =
        Harness.checkString "m is the master itself"
          (B.xprvToBase58 mHex, B.xprvToBase58 (B.derivePath (mHex, "m")))

      val () = Harness.section "ckdPriv builds the vector-1 chain step by step"
      (* m -> m/0' -> m/0'/1 -> m/0'/1/2' -> .../2 -> .../1000000000 *)
      val n0 = B.ckdPriv (mHex, hardened)                 (* m/0'  *)
      val n1 = B.ckdPriv (n0, 0w1)                        (* m/0'/1 *)
      val n2 = B.ckdPriv (n1, Word32.orb (0w2, hardened)) (* m/0'/1/2' *)
      val n3 = B.ckdPriv (n2, 0w2)                        (* m/0'/1/2'/2 *)
      val n4 = B.ckdPriv (n3, 0w1000000000)              (* .../1000000000 *)
      val expect = #nodes tv1
      fun nth k = List.nth (expect, k)
      val () = Harness.checkString "ckdPriv m/0'" (#xprv (nth 1), B.xprvToBase58 n0)
      val () = Harness.checkString "ckdPriv m/0'/1" (#xprv (nth 2), B.xprvToBase58 n1)
      val () = Harness.checkString "ckdPriv m/0'/1/2'" (#xprv (nth 3), B.xprvToBase58 n2)
      val () = Harness.checkString "ckdPriv m/0'/1/2'/2" (#xprv (nth 4), B.xprvToBase58 n3)
      val () = Harness.checkString "ckdPriv .../1000000000" (#xprv (nth 5), B.xprvToBase58 n4)

      val () = Harness.section "hardened index notations agree"
      (* "0'", "0h", "0H" all mean index 0 + 2^31. *)
      val a = B.xprvToBase58 (B.derivePath (mHex, "m/0'"))
      val b = B.xprvToBase58 (B.derivePath (mHex, "m/0h"))
      val c = B.xprvToBase58 (B.derivePath (mHex, "m/0H"))
      val () = Harness.checkString "0' == 0h" (a, b)
      val () = Harness.checkString "0' == 0H" (a, c)
      val () = Harness.checkString "ckdPriv hardened == derivePath 0'"
                 (a, B.xprvToBase58 (B.ckdPriv (mHex, hardened)))

      val () = Harness.section "neuter / address shape"
      val pub = B.neuter mHex
      val addr = B.toAddressP2PKH pub
      val () = Harness.checkBool "P2PKH address starts with '1'"
                 (true, String.size addr > 0 andalso String.sub (addr, 0) = #"1")
      val () = Harness.checkString "master address == vector"
                 (valOf (#addr (nth 0)), addr)

      val () = Harness.section "derivePath rejects malformed paths"
      val () = Harness.checkRaises "non-numeric component" (fn () => B.derivePath (mHex, "m/abc"))
      val () = Harness.checkRaises "index out of range" (fn () => B.derivePath (mHex, "m/4294967296"))

      val () = Harness.section "Base58 decode round-trip"
      (* known BIP-32 vector-1 master xprv / xpub *)
      val xprv0 = #xprv (nth 0)
      val xpub0 = #xpub (nth 0)
      (* encode (decode s) = s on a known test vector *)
      val () = Harness.checkString "xprvFromBase58 then re-encode == xprv"
                 (xprv0, B.xprvToBase58 (valOf (B.xprvFromBase58 xprv0)))
      val () = Harness.checkString "xpubFromBase58 then re-encode == xpub"
                 (xpub0, B.xpubToBase58 (valOf (B.xpubFromBase58 xpub0)))
      (* full chain: encode (decode (encode k)) = encode k for a derived node *)
      val k = B.derivePath (mHex, "m/0'/1/2'")
      val () = Harness.checkString "decode(encode xprv) round-trip on derived node"
                 (B.xprvToBase58 k,
                  B.xprvToBase58 (valOf (B.xprvFromBase58 (B.xprvToBase58 k))))
      val () = Harness.checkString "decode(encode xpub) round-trip on derived node"
                 (B.xpubToBase58 (B.neuter k),
                  B.xpubToBase58 (valOf (B.xpubFromBase58 (B.xpubToBase58 (B.neuter k)))))
      (* malformed / mismatched inputs -> NONE *)
      val () = Harness.checkBool "xprvFromBase58 of an xpub = NONE (wrong version)"
                 (true, not (Option.isSome (B.xprvFromBase58 xpub0)))
      val () = Harness.checkBool "xpubFromBase58 of an xprv = NONE (wrong version)"
                 (true, not (Option.isSome (B.xpubFromBase58 xprv0)))
      val () = Harness.checkBool "xprvFromBase58 of garbage = NONE"
                 (true, not (Option.isSome (B.xprvFromBase58 "not-valid-base58-0OIl")))
      val () = Harness.checkBool "xprvFromBase58 of truncated = NONE"
                 (true, not (Option.isSome (B.xprvFromBase58 (String.substring (xprv0, 0, 20)))))

      val () = Harness.section "Base58 decode rejects invalid keys (vector 5)"
      val () =
        List.app
          (fn (name, s) =>
             Harness.check name
               (not (Option.isSome (B.xprvFromBase58 s))
                andalso not (Option.isSome (B.xpubFromBase58 s))))
          tv5
      (* Boundaries: x = p + 1 is not a canonical encoding of x = 1 (which is on
         the curve), and n - 1 is the largest private key. *)
      val () = Harness.check "public key x = p + 1 rejected"
        (not (Option.isSome (B.xpubFromBase58
          "xpub661MyMwAqRbcEYSGagKuFUqExQV8d2eizDP5SamP9TcLeqAk9JsrNexcG8NM1e7pUTmPTYnmQTEssMJ6YvEAe8w7KvH1XbnDM59G6jEjkSd")))
      val () = Harness.check "public key x = 1 accepted"
        (Option.isSome (B.xpubFromBase58
          "xpub661MyMwAqRbcEYSGagKuFUqExQV8d2eizDP5SamP9TcLeqAk9JsrNexcG6RbqQfnd36AKjD4Vscsv2hKdocSzS6EYHCuHT6L6Ef74ur2oh4"))
      val () = Harness.check "private key n - 1 accepted"
        (Option.isSome (B.xprvFromBase58
          "xprv9s21ZrQH143K24MoUenttLtWQNeeDZvsczTUeCMmb85Mn2qbbmZbpre8QsLaa15AMsxwHTWRvYFRMGYgJA9H3rQQmvZRw7t4URk73fE32Rm"))

      val () = Harness.section "depth limit"
      (* depth byte 0xFF: still a valid key, but it can have no children *)
      val deep = valOf (B.xprvFromBase58
        "xprvJ8qzNMLsVYcTn85bWagzWezfS4FC9ZCswpfXc24NwAuyNoAxqSEcxePGtjkU9ziMLwrdxoVML4EYPS5P2BXVTqAXBSaHNufrMgHCaXzJ8cw")
      fun tooDeep f = (ignore (f ()); false) handle B.DepthExceeded => true
      val () = Harness.check "ckdPriv below depth 255 raises DepthExceeded"
                 (tooDeep (fn () => B.ckdPriv (deep, hardened)))
      val () = Harness.check "derivePath below depth 255 raises DepthExceeded"
                 (tooDeep (fn () => B.derivePath (deep, "m/0'")))

      val () = Harness.section "derivePath rejects empty components"
      fun invalid p =
        (ignore (B.derivePath (mHex, p)); false)
        handle B.InvalidPath q => q = p
      val () =
        List.app (fn p => Harness.check ("\"" ^ p ^ "\" is invalid") (invalid p))
          ["m//0", "/0", "m/0/", "m/", "/", "//", "m/0'/abc"]
      val () = Harness.checkString "empty path is the key itself"
                 (B.xprvToBase58 mHex, B.xprvToBase58 (B.derivePath (mHex, "")))
      val () = Harness.checkString "leading m is optional" (a, B.xprvToBase58 (B.derivePath (mHex, "0'")))
      (* The whole path is checked before the first (here impossible) step. *)
      val () = Harness.check "malformed tail reported before deriving"
                 ((ignore (B.derivePath (deep, "m/0/abc")); false)
                  handle B.InvalidPath _ => true | B.DepthExceeded => false)
    in
      ()
    end
end
