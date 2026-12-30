(* test_mnemonic.sml -- the vendored sml-bip39 and sml-secp256k1 as used with
   this library.

   The expected keys come from a separate Python program: hashlib's PBKDF2,
   unicodedata's NFKD, and its own curve and Base58Check code. *)

structure MnemonicTests =
struct
  open Support

  val mnemonic =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
    \abandon abandon about"

  fun master passphrase =
    B.masterFromSeedHex
      (Bip39.mnemonicToSeedHex { mnemonic = mnemonic, passphrase = passphrase })

  fun run () =
    let
      val () = Harness.section "mnemonic with an accented passphrase"
      (* "caf\u00e9" in UTF-8, with one code point and with a combining accent *)
      val composed = "caf\195\169"
      val decomposed = "cafe\204\129"
      val expected =
        "xprv9s21ZrQH143K2sBcw8guqVn5wzVpeqKxWt1jz8SJg2fMqcTmB1bxWxSDzEShofYZfZBgWgYU1uggiCKWVh35qb6rafdBE2ZD81SSez9Peiy"
      val () = Harness.checkString "composed: master xprv"
                 (expected, B.xprvToBase58 (master composed))
      val () = Harness.checkString "decomposed: the same master"
                 (expected, B.xprvToBase58 (master decomposed))
      val node = B.derivePath (master composed, "m/44'/0'/0'/0/0")
      val () = Harness.checkString "m/44'/0'/0'/0/0 xprv"
                 ("xprvA2wEDTnxUmjPg7vtycYkWsqodd4mCE2wnbKtWBH79Xv4j7tRDGAVi3WmE2Rf9JJWet5sseTdwLE6wfwFgNDGgRM9nh3nHMK7o3ZwS2zJTB4",
                  B.xprvToBase58 node)
      val () = Harness.checkString "m/44'/0'/0'/0/0 address"
                 ("181uaYvdKkcqKHwP77DGutmkXiJcET3qvx", B.toAddressP2PKH (B.neuter node))
      val () = Harness.checkString "no passphrase: address unchanged"
                 ("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
                  B.toAddressP2PKH (B.neuter (B.derivePath (master "", "m/44'/0'/0'/0/0"))))

      val () = Harness.section "secp256k1 rejects a key off the curve"
      (* r is the x of G and s is the hash, so u1*G = G. With the key (0,0) the
         other term, (r/s)*Q, used to vanish when r/s mod n is even, as it is
         for this hash, and anyone could sign. *)
      val hash = String.implode (List.tabulate (32, fn i => Char.chr (i + 2)))
      val gx = hex "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
      val forged = hex "30440220" ^ gx ^ hex "0220" ^ hash
      val zeroKey = String.implode (#"\004" :: List.tabulate (64, fn _ => #"\000"))
      val () = Harness.check "forged signature for the key (0,0)"
                 (not (Secp256k1.ecdsaVerify zeroKey hash forged))
      val sk = hash
      val () = Harness.check "a real signature still verifies"
                 (Secp256k1.ecdsaVerify (Secp256k1.pubkey sk) hash (Secp256k1.ecdsaSign sk hash))
    in
      ()
    end
end
