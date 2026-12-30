(* nfkd.sml -- Unicode normalization form KD (UAX #15) of UTF-8 strings.

   Every codepoint is replaced by its full compatibility decomposition (from
   [Bip39NfkdData]; Hangul syllables by formula), then each run of combining
   marks is stably sorted by canonical combining class. *)

structure Bip39Nfkd :> sig val nfkd : string -> string end =
struct
  fun hex s =
    CharVector.foldl
      (fn (c, n) =>
         n * 16 + (if Char.isDigit c then ord c - ord #"0" else ord c - ord #"A" + 10))
      0 s

  (* [text] is entries "key=value " ; [f] turns the two fields into an element. *)
  fun parse f text =
    Vector.fromList
      (List.map
         (fn e =>
            case String.fields (fn c => c = #"=") e of
              [k, v] => f (k, v)
            | _ => raise Fail "Bip39Nfkd: bad table entry")
         (String.tokens (fn c => c = #" ") text))

  val decompositions : (int * int list) vector =
    parse (fn (k, v) => (hex k, List.map hex (String.tokens (fn c => c = #"+") v)))
      Bip39NfkdData.decompositions

  val classes : (int * int * int) vector =
    parse
      (fn (k, v) =>
         case String.fields (fn c => c = #"-") k of
           [lo, hi] => (hex lo, hex hi, hex v)
         | _ => raise Fail "Bip39Nfkd: bad table entry")
      Bip39NfkdData.combiningClasses

  (* Binary search; [cmp x] tells where the wanted element lies relative to x. *)
  fun search cmp v =
    let
      fun go (lo, hi) =
        if lo > hi then NONE
        else
          let
            val mid = (lo + hi) div 2
            val x = Vector.sub (v, mid)
          in
            case cmp x of
              EQUAL => SOME x
            | LESS => go (lo, mid - 1)
            | GREATER => go (mid + 1, hi)
          end
    in go (0, Vector.length v - 1) end

  fun combiningClass cp =
    case search (fn (lo, hi, _) =>
                   if cp < lo then LESS else if cp > hi then GREATER else EQUAL) classes of
      SOME (_, _, c) => c
    | NONE => 0

  fun decompose cp =
    if cp < 0x80 then [cp]
    else if cp >= 0xAC00 andalso cp <= 0xD7A3 then
      let
        val s = cp - 0xAC00
        val t = s mod 28
        val lv = [0x1100 + s div 588, 0x1161 + (s mod 588) div 28]
      in if t = 0 then lv else lv @ [0x11A7 + t] end
    else
      case search (fn (k, _) => Int.compare (cp, k)) decompositions of
        SOME (_, d) => d
      | NONE => [cp]

  (* Sort each run of codepoints of non-zero class, keeping the order of equal
     classes. [run] is the current run and [acc] the finished output, both
     reversed, so [run] is in descending order of class. *)
  fun reorder cps =
    let
      fun insert (x, []) = [x]
        | insert (x : int * int, y :: ys) =
            if #1 x >= #1 y then x :: y :: ys else y :: insert (x, ys)
      fun flush (run, acc) = List.map #2 run @ acc
      fun go ([], run, acc) = rev (flush (run, acc))
        | go (cp :: rest, run, acc) =
            (case combiningClass cp of
               0 => go (rest, [], cp :: flush (run, acc))
             | c => go (rest, insert ((c, cp), run), acc))
    in go (cps, [], []) end

  (* Strict UTF-8 decoding: NONE for truncated, overlong, surrogate or
     out-of-range sequences. *)
  fun decode s =
    let
      val n = String.size s
      fun byte i = ord (String.sub (s, i))
      (* k more continuation bytes from i *)
      fun tail (0, i, v) = SOME (v, i)
        | tail (k, i, v) =
            if i < n andalso byte i div 64 = 2
            then tail (k - 1, i + 1, v * 64 + byte i mod 64)
            else NONE
      fun go (i, acc) =
        if i >= n then SOME (rev acc)
        else
          let
            val b = byte i
            fun multi (k, lead, least) =
              case tail (k, i + 1, lead) of
                NONE => NONE
              | SOME (v, j) =>
                  if v < least orelse v > 0x10FFFF
                     orelse (v >= 0xD800 andalso v <= 0xDFFF)
                  then NONE
                  else go (j, v :: acc)
          in
            if b < 0x80 then go (i + 1, b :: acc)
            else if b < 0xC0 then NONE
            else if b < 0xE0 then multi (1, b - 0xC0, 0x80)
            else if b < 0xF0 then multi (2, b - 0xE0, 0x800)
            else if b < 0xF8 then multi (3, b - 0xF0, 0x10000)
            else NONE
          end
    in go (0, []) end

  fun encode cp =
    let fun cont d = chr (0x80 + cp div d mod 64)
    in
      String.implode
        (if cp < 0x80 then [chr cp]
         else if cp < 0x800 then [chr (0xC0 + cp div 64), cont 1]
         else if cp < 0x10000 then [chr (0xE0 + cp div 4096), cont 64, cont 1]
         else [chr (0xF0 + cp div 262144), cont 4096, cont 64, cont 1])
    end

  fun nfkd s =
    if CharVector.all (fn c => ord c < 0x80) s then s
    else
      case decode s of
        NONE => s
      | SOME cps =>
          String.concat
            (List.map encode (reorder (List.concat (List.map decompose cps))))
end
