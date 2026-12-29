; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_B6_ClampU8 ; B076 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_PackRGB ; B077 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_Luma ; B078 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_Lerp ; B079 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_Dot3 ; B080 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_Cross3 ; B081 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_Normalize3 ; B082 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_Lambert ; B083 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_ImageBytes ; B084 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_ClearPixels ; B085 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_PutPixel ; B086 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_Edge2 ; B087 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_DepthTest ; B088 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_GradientRow ; B089 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B6_BmpHeader ; B090 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
