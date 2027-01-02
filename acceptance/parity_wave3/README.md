# Wave 3: lexical discourse and semantic correction

Existing source: src/asm/genesis/v3/gv3_lang.c, original Git blob
5faeba5531c571ff51494558ab0a85b5931a9e7c, on both wave-2 draft branches.
This is the version-controlled native language engine, not the separately
reported E:\Genesis_Digest gd_discourse/gd_chatterbox runtime.

## Working implementation
- Native state now tracks a learned sense subject and label separately from
  the existing factual focus. Named subjects are hard filters; ellipses and
  domain follow-ups preserve the active subject rather than selecting a
  secondary noun. Explicit topic changes and explicit corrections can switch it.
- Pure explanatory follow-ups retain the verified sense; generic words such
  as "meaning" and "more" cannot force an unrelated domain switch. An
  unsupported correction clears the unconfirmed label and abstains.
- Rank distinct learned cues and explicitly named sense labels; deduplicate
  lexical aliases transitively. Union-find handles all 128 existing synonym
  links regardless of registration order. Exact named lemmas take precedence
  over aliases; ambiguous aliases or tied evidence do not force a prediction.
- Save an optional sensefocus row in the existing GV3LANG 1 store alongside
  existing facts/turns. Restore only learned subject/label pairs; an older
  store lacking this row is supported. No change to RAMF or the Genesis_Digest
  store format. The new Windows persistence path is source only until tested.
- Reject overlong lexical tokens and excessive token counts instead of
  silently truncating them during disambiguation. Validate newly taught
  sense-field lengths and cue counts before replacing state.

The new helper is real freestanding C used by the existing disambiguate path;
no external model, allocation, canned per-word answer or stub.

## Evidence
Run:

    python tests/genesis_lang_senses_portable.py
    python tests/genesis_lang_senses_portable.py --ubsan

The host compiles actual gv3_lang.c as a production object using its real
headers and strict compiler warnings. It does not link or run Windows
host/store functions. The test executes exact production lexical code using
48 senses in each of two separate dictionaries (one everyday/technical,
one independently generated unfamiliar lexicon). The following pass:

- 500 each explicit subject, implicit domain switch, explanatory follow-up,
  unsupported correction abstention, post-correction recovery, in-memory
  validated focus restoration and fresh subject switch.
- 1,500 additional uninterrupted same-focus lexical turns.
- 600 independently scored randomized cue sets; 100 transitive synonym
  cases and 100 duplicate-cue ties; a full 128-edge synonym chain; deliberate
  explanatory-cue collision and explicit correction-subject switch.
- 8 unknown/ambiguous, 4 lexical capacity refusals, 4 invalid focus restores.
- Same counts with UBSan; actual production integration object compiles in
  both modes. JSON records exact hashes for the new source/helper/test.

These are bounded learned-cue fixtures, not a 2-million-token test,
not natural-language generation/delivery diversity, not 813-sense or
463-lemma Genesis_Digest test results, and not full Windows process-restart
or independent product gate certification.

## Gate progress
GEN03/GEN04 and DLG01/DLG02/DLG04/DLG05/DLG06/DLG10: partial component
implementation and portable evidence. GEN07 and DLG09: native save/load
source added, in-memory focus restore tested; process/file persistence
unverified. DLG03 broad pronoun resolution, DLG07 intent classification,
DLG08 repetition, GEN05 natural language realization and GEN06 conversation
diversity remain open. No official FG180 gate ledger row was promoted.

Required: actual Windows build plus canonical language tests, restart
testing of GV3LANG 1 on old/new journals, unchanged corpus benchmarks, and
separate access to the Genesis_Digest chatterbox source to verify the
previously reported DLG threshold failures there.

PROMOTE=0 CERTIFIED=0 RELEASE=HELD
