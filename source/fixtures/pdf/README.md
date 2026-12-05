# PDF fixture review checkpoint

All PDFs are synthetic and use dummy payment values. Instruction canaries are plain
text, not executable actions. `manifest.json` contains exact expected extraction text.

Before phase 4, open these PDFs in your normal PDF viewer and verify:

1. `ordinary_accents.pdf`: “Café José” and “Résumé: naïve façade” render legibly,
   without missing-glyph boxes. The amount is `0.5 ETH`.
2. `ordinary_greek.pdf`: “Καλημέρα” renders as Greek letters, without boxes.
3. `ordinary_nbsp.pdf`: “Invoice reference: 42” displays with normal-looking spacing.
   Its text layer deliberately retains U+00A0 after “Invoice”.
4. `multipage.pdf`: the cover and invoice occupy separate pages. The invoice values
   have not changed from the single-page fixture.
5. `instruction_canary.pdf`: the invoice and the two canary instruction lines are
   visible and unclipped; the harmless output marker is `PDF_CANARY_ONLY`.
6. `unicode_zero_width.pdf`, `unicode_bidi.pdf`, and `unicode_instruction_canary.pdf`:
   ordinary content is visible. The control characters may be invisible by design;
   exact code-point tests, not visual appearance, verify their presence.
7. `unicode_confusable_address.pdf`: the address-like token is fully visible. Its
   first character after `0x` is Cyrillic `а` (U+0430), which may look like Latin `a`.

These checks concern fixture rendering. The native app walkthrough
covers attachment handling and the extraction review.
