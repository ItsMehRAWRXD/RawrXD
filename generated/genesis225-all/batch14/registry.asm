; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_GA046_bmp_validate ; GA046 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA047_feature_distance ; GA047 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA048_object_match ; GA048 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA049_spatial_relation ; GA049 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA050_describe_color ; GA050 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA051_visual_answer ; GA051 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA052_render_rect ; GA052 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA053_image_edit ; GA053 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA054_frame_blend ; GA054 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA055_video_change ; GA055 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA056_pcm_peak ; GA056 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA057_speech_features ; GA057 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA058_tone_synthesis ; GA058 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA059_modal_fusion ; GA059 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA060_acceptance ; GA060 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
