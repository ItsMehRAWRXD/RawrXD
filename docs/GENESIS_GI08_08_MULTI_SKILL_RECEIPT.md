# Genesis GI08.08 — Persistent multi-skill acquisition

Focused executable acceptance for two independently learned skills stored in
one registry image and restored in a separate process.

```ini
BASELINE=c0e18f581d
CORRECTIVE_CHANGE=registry-nonvolatile-preservation
SKILLS=min,max
TRAINING=PASS
SINGLE_IMAGE_SAVE=PASS
INDEPENDENT_RESTORE=PASS
MIN_QUERY=min(83,29)
MIN_RESULT=29
MAX_QUERY=max(83,29)
MAX_RESULT=83
```

The restored process selected and executed both persisted skills from the same
registry image. This receipt does not claim nested composition or cross-
assignment generalization.
