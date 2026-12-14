# Genesis RAMF geometry status receipt

The fixed-width negative matrix now requires exact rejection codes rather than
generic nonzero failure. Each of the ten fixed-width sections returned
`invalid_geometry` from both the C++ oracle and independent MASM validator.

| Check | Result |
| --- | --- |
| Incorrect-width cases | `10/10` |
| C++ exact status | `invalid_geometry` |
| MASM exact status | `7` (`invalid_geometry`) |
| Runtime exit | `0` |
| Executable SHA-256 | `36F22587EDFDE74757834DB9ABB46CB3FB0009F0FE9353EE25D36858EFFC8D4B` |

Build output:
`E:\reap-convergence-build\width-status\ramf_width_negative_test.exe`
