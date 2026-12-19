$content = Get-Content -Raw -Path "F:\rawrxd\CMakeLists.txt"

$oldBlock = @"
    set(RAWRXD_NATIVE_IDE_SOURCES
        src/win32app/Win32IDE_MenuHandlers.cpp
        src/win32app/main_win32.cpp
        src/win32app/Win32IDE.rc
        src/win32app/Win32IDE.cpp
        src/win32app/Win32IDE_Sidebar.cpp
        src/win32app/Win32IDE_VSCodeUI.cpp
        src/win32app/Win32IDE_AgentPanel.cpp
        src/win32app/Win32IDE_AgentControllerBridge.cpp
        src/rawr_core.cpp
        src/agent/agent_controller.cpp
        src/win32app/Win32IDE_LspCommands.cpp
        src/win32app/Win32IDE_SastBridge.cpp
        src/win32app/Win32IDE_BuildParser.cpp
        src/win32app/Win32IDE_SecurityDashboard.cpp
        src/win32app/Win32IDE_PromptTemplates.cpp
        src/win32app/Win32IDE_TestExplorerTree.cpp
        src/win32app/Win32IDE_WatchUI.cpp
        src/win32app/Win32IDE_CoverageBridge.cpp
        src/win32app/Win32IDE_SubAgentPanel.cpp
        src/subagent_core.cpp
        src/agent_history.cpp
        src/agent_policy.cpp
        src/agent/autonomous_subagent.cpp
        src/win32app/Win32IDE_PowerShellPanel.cpp
        src/win32app/Win32IDE_PowerShell.cpp
        src/win32app/Win32IDE_Logger.cpp
        src/win32app/Win32TerminalManager.cpp
        src/win32app/Win32IDE_FileOps.cpp
        src/win32app/Win32IDE_Commands.cpp
        src/win32app/Win32IDE_Debugger.cpp
        src/win32app/Win32NativeDebugBackend.cpp
        `$<$<BOOL:`${TARGET deep2_engine_lib}>:src/win32app/Win32IDE_AgenticBridge.cpp>
        `$<$<BOOL:`${TARGET deep2_engine_lib}>:src/win32app/Win32IDE_Deep2Bridge.cpp>
        src/win32app/Win32IDE_AgentCommands.cpp
        src/win32app/Win32IDE_AgenticLoopBridge.cpp
        src/win32app/Win32IDE_GhostText.cpp
        src/win32app/Win32IDE_GhostTextIntegration.cpp
        # Batch 1: Core Editor Features (15 features)
        src/win32app/Win32IDE_SyntaxHighlight.cpp
        src/win32app/Win32IDE_MultiCursor.cpp
        src/win32app/Win32IDE_Minimap.cpp
        src/win32app/Win32IDE_Breadcrumbs.cpp
        src/win32app/Win32IDE_OutlinePanel.cpp
        src/win32app/Win32IDE_DiffView.cpp
        src/win32app/Win32IDE_CommandPalette.cpp
        src/win32app/Win32IDE_QuickOpen.cpp
        src/win32app/Win32IDE_CodeCompletion.cpp
        src/win32app/Win32IDE_CompletionHelpers.cpp
        src/win32app/Win32IDE_ProblemsHelpers.cpp
        src/win32app/Win32IDE_Annotations.cpp
        src/win32app/Win32IDE_LinkGapHelpers.cpp
        src/win32app/Win32IDE_PeekOverlay.cpp
        src/win32app/Win32IDE_MissingActions.cpp
        src/win32app/Win32IDE_InlineCompletion.cpp
        src/win32app/Win32IDE_GoToSymbol.cpp
        src/win32app/Win32IDE_ReferencesPanel.cpp
        src/win32app/Win32IDE_SemanticIndex.cpp
        src/win32app/Win32IDE_RenamePreview.cpp
        src/win32app/Win32IDE_HoverTooltips.cpp
        # Batch 2: LSP/Language Features (15 features)
        src/win32app/Win32IDE_LSPClient.cpp
        src/win32app/Win32IDE_LSPClient_Additions.cpp
        src/win32app/AdvancedLSPClient.cpp
        src/win32app/Win32IDE_LSPServer.cpp
        src/lsp/RawrXD_LSPServer.cpp
        src/lsp/MasmLspSession.cpp
        src/core/semantic_code_intelligence.cpp
        # BATCH17_USE_AGENTIC_LIB: src/agentic/BackendRouter.cpp
        # BATCH17_USE_AGENTIC_LIB: src/agentic/PersistentTaskBacklog.cpp
        # BATCH17_USE_AGENTIC_LIB: src/agentic/RawrSwarmEvents.cpp
        src/win32app/Win32IDE_LanguagePlugin.cpp
        src/win32app/Win32IDE_SnippetEngine.cpp
        src/win32app/Win32IDE_SemanticTokens.cpp
        src/win32app/Win32IDE_CodeActions.cpp
        src/core/problems_aggregator.cpp
        src/win32app/OutlinePanel.h
        src/win32app/Win32IDE_SemanticPanel.cpp
        src/win32app/RawrXD_SymbolEngine.cpp
        # Batch 3: AI/Agent Features (15 features)
        src/win32app/Win32IDE_ChatWindow.cpp
        src/win32app/Win32IDE_ChatWindow.h
        src/win32app/Win32IDE_ContextMentionParser.cpp
        src/win32app/context/context_mention_parser.cpp
        src/win32app/context/context_mention_parser.h
        src/win32app/Win32IDE_ConsentPrompt.cpp
        src/win32app/ConsentPrompt.h
        src/win32app/Win32IDE_AgentExecutor.cpp
        src/win32app/Win32IDE_AgentExecutor.h
        src/win32app/Win32IDE_AutonomousLoop.cpp
        src/win32app/Win32IDE_AutonomousLoop.h
        src/win32app/Win32IDE_AgentExecutionFSM.cpp
        src/win32app/Win32IDE_AgentExecutionFSM.h
        src/win32app/Win32IDE_PromptTemplates.cpp
        src/win32app/Win32IDE_StaticAnalysisPanel.cpp
        src/win32app/Win32IDE_AgentStepTimeline.h
        src/win32app/DialogBoxWithInput.cpp
        src/win32app/DialogBoxWithInput.h
        src/win32app/AutonomousAgent.cpp
        src/win32app/Win32IDE_AutonomousAgent.cpp
        src/win32app/Win32IDE_ProjectRagLite.cpp
        src/win32app/Win32IDE_AgenticBrowser.cpp
        src/win32app/Win32IDE_AgenticBrowser.h
        src/win32app/Win32IDE_ModelManager.cpp
        src/win32app/Win32IDE_ModelManager.h
        src/win32app/Win32IDE_SecurityScans.cpp
        src/win32app/Win32IDE_AgentHistory.cpp
        src/win32app/ExtensionSandboxManager.cpp
        src/win32app/ExtensionSandboxManager.h
        src/core/prompt_template_engine.cpp
        src/core/static_analysis_engine.cpp
        # Batch 4: Project/Workspace/Git/Terminal/Themes (15 features)
        src/win32app/Win32IDE_Project.cpp
        src/win32app/Win32IDE_SearchPanel.cpp
        src/win32app/Win32IDE_TaskRunner.cpp
        src/win32app/Win32IDE_TerminalTabs.cpp
        src/win32app/Win32IDE_ProblemsPanel.cpp
        src/win32app/Win32IDE_CompilerPanel.cpp
        src/win32app/Win32IDE_Settings.cpp
        src/win32app/Win32IDE_Settings.h
        src/win32app/Win32IDE_Git.cpp
        src/win32app/Win32IDE_Git.h
    )
"@

$newBlock = @"
    set(RAWRXD_NATIVE_IDE_SOURCES
        src/win32app/Win32IDE_MenuHandlers.cpp
        src/win32app/main_win32.cpp
        src/win32app/Win32IDE.rc
        src/win32app/Win32IDE.cpp
        src/win32app/Win32IDE_Sidebar.cpp
        src/win32app/Win32IDE_VSCodeUI.cpp
        src/win32app/Win32IDE_AgentPanel.cpp
        src/win32app/Win32IDE_AgentControllerBridge.cpp
        src/rawr_core.cpp
        src/agent/agent_controller.cpp
        src/win32app/Win32IDE_LspCommands.cpp
        src/win32app/Win32IDE_SastBridge.cpp
        src/win32app/Win32IDE_BuildParser.cpp
        src/win32app/Win32IDE_SecurityDashboard.cpp
        src/win32app/Win32IDE_PromptTemplates.cpp
        src/win32app/Win32IDE_TestExplorerTree.cpp
        src/win32app/Win32IDE_WatchUI.cpp
        src/win32app/Win32IDE_CoverageBridge.cpp
        src/win32app/Win32IDE_SubAgentPanel.cpp
        src/subagent_core.cpp
        src/agent_history.cpp
        src/agent_policy.cpp
        src/agent/autonomous_subagent.cpp
        src/win32app/Win32IDE_PowerShellPanel.cpp
        src/win32app/Win32IDE_PowerShell.cpp
        src/win32app/Win32IDE_Logger.cpp
        src/win32app/Win32TerminalManager.cpp
        src/win32app/Win32IDE_FileOps.cpp
        src/win32app/Win32IDE_Commands.cpp
        src/win32app/Win32IDE_Debugger.cpp
        src/win32app/Win32NativeDebugBackend.cpp
        src/win32app/Win32IDE_AgentCommands.cpp
        src/win32app/Win32IDE_AgenticLoopBridge.cpp
        src/win32app/Win32IDE_GhostText.cpp
        src/win32app/Win32IDE_GhostTextIntegration.cpp
        # Batch 1: Core Editor Features (15 features)
        src/win32app/Win32IDE_SyntaxHighlight.cpp
        src/win32app/Win32IDE_MultiCursor.cpp
        src/win32app/Win32IDE_Minimap.cpp
        src/win32app/Win32IDE_Breadcrumbs.cpp
        src/win32app/Win32IDE_OutlinePanel.cpp
        src/win32app/Win32IDE_DiffView.cpp
        src/win32app/Win32IDE_CommandPalette.cpp
        src/win32app/Win32IDE_QuickOpen.cpp
        src/win32app/Win32IDE_CodeCompletion.cpp
        src/win32app/Win32IDE_CompletionHelpers.cpp
        src/win32app/Win32IDE_ProblemsHelpers.cpp
        src/win32app/Win32IDE_Annotations.cpp
        src/win32app/Win32IDE_LinkGapHelpers.cpp
        src/win32app/Win32IDE_PeekOverlay.cpp
        src/win32app/Win32IDE_MissingActions.cpp
        src/win32app/Win32IDE_InlineCompletion.cpp
        src/win32app/Win32IDE_GoToSymbol.cpp
        src/win32app/Win32IDE_ReferencesPanel.cpp
        src/win32app/Win32IDE_SemanticIndex.cpp
        src/win32app/Win32IDE_RenamePreview.cpp
        src/win32app/Win32IDE_HoverTooltips.cpp
        # Batch 2: LSP/Language Features (15 features)
        src/win32app/Win32IDE_LSPClient.cpp
        src/win32app/Win32IDE_LSPClient_Additions.cpp
        src/win32app/AdvancedLSPClient.cpp
        src/win32app/Win32IDE_LSPServer.cpp
        src/lsp/RawrXD_LSPServer.cpp
        src/lsp/MasmLspSession.cpp
        src/core/semantic_code_intelligence.cpp
        # BATCH17_USE_AGENTIC_LIB: src/agentic/BackendRouter.cpp
        # BATCH17_USE_AGENTIC_LIB: src/agentic/PersistentTaskBacklog.cpp
        # BATCH17_USE_AGENTIC_LIB: src/agentic/RawrSwarmEvents.cpp
        src/win32app/Win32IDE_LanguagePlugin.cpp
        src/win32app/Win32IDE_SnippetEngine.cpp
        src/win32app/Win32IDE_SemanticTokens.cpp
        src/win32app/Win32IDE_CodeActions.cpp
        src/core/problems_aggregator.cpp
        src/win32app/OutlinePanel.h
        src/win32app/Win32IDE_SemanticPanel.cpp
        src/win32app/RawrXD_SymbolEngine.cpp
        # Batch 3: AI/Agent Features (15 features)
        src/win32app/Win32IDE_ChatWindow.cpp
        src/win32app/Win32IDE_ChatWindow.h
        src/win32app/Win32IDE_ContextMentionParser.cpp
        src/win32app/context/context_mention_parser.cpp
        src/win32app/context/context_mention_parser.h
        src/win32app/Win32IDE_ConsentPrompt.cpp
        src/win32app/ConsentPrompt.h
        src/win32app/Win32IDE_AgentExecutor.cpp
        src/win32app/Win32IDE_AgentExecutor.h
        src/win32app/Win32IDE_AutonomousLoop.cpp
        src/win32app/Win32IDE_AutonomousLoop.h
        src/win32app/Win32IDE_AgentExecutionFSM.cpp
        src/win32app/Win32IDE_AgentExecutionFSM.h
        src/win32app/Win32IDE_PromptTemplates.cpp
        src/win32app/Win32IDE_StaticAnalysisPanel.cpp
        src/win32app/Win32IDE_AgentStepTimeline.h
        src/win32app/DialogBoxWithInput.cpp
        src/win32app/DialogBoxWithInput.h
        src/win32app/AutonomousAgent.cpp
        src/win32app/Win32IDE_AutonomousAgent.cpp
        src/win32app/Win32IDE_ProjectRagLite.cpp
        src/win32app/Win32IDE_AgenticBrowser.cpp
        src/win32app/Win32IDE_AgenticBrowser.h
        src/win32app/Win32IDE_ModelManager.cpp
        src/win32app/Win32IDE_ModelManager.h
        src/win32app/Win32IDE_SecurityScans.cpp
        src/win32app/Win32IDE_AgentHistory.cpp
        src/win32app/ExtensionSandboxManager.cpp
        src/win32app/ExtensionSandboxManager.h
        src/core/prompt_template_engine.cpp
        src/core/static_analysis_engine.cpp
        # Batch 4: Project/Workspace/Git/Terminal/Themes (15 features)
        src/win32app/Win32IDE_Project.cpp
        src/win32app/Win32IDE_SearchPanel.cpp
        src/win32app/Win32IDE_TaskRunner.cpp
        src/win32app/Win32IDE_TerminalTabs.cpp
        src/win32app/Win32IDE_ProblemsPanel.cpp
        src/win32app/Win32IDE_CompilerPanel.cpp
        src/win32app/Win32IDE_Settings.cpp
        src/win32app/Win32IDE_Settings.h
        src/win32app/Win32IDE_Git.cpp
        src/win32app/Win32IDE_Git.h
    )
    # Deep2-dependent sources - only add when deep2_engine_lib is available
    if(TARGET deep2_engine_lib)
        list(APPEND RAWRXD_NATIVE_IDE_SOURCES
            src/win32app/Win32IDE_AgenticBridge.cpp
            src/win32app/Win32IDE_Deep2Bridge.cpp
        )
        message(STATUS "RawrXD-Win32IDE-Native: Deep2 bridge sources INCLUDED")
    else()
        message(STATUS "RawrXD-Win32IDE-Native: Deep2 bridge sources EXCLUDED (deep2_engine_lib not available)")
    endif()
"@

if ($content -match [regex]::Escape($oldBlock)) {
    $content = $content -replace [regex]::Escape($oldBlock), $newBlock
    Set-Content -Path "F:\rawrxd\CMakeLists.txt" -Value $content -Encoding UTF8
    Write-Host "Replacement successful"
} else {
    Write-Host "Pattern not found - trying alternative approach"
    # Try with the exact text from file
    $content2 = Get-Content -Raw -Path "F:\rawrxd\CMakeLists.txt"
    $idx = $content2.IndexOf("src/win32app/Win32IDE_AgenticBridge.cpp`r`n        `$<\$<BOOL:`${TARGET deep2_engine_lib}>:src/win32app/Win32IDE_Deep2Bridge.cpp>")
    if ($idx -ge 0) {
        Write-Host "Found at index $idx"
    }
}