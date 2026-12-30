from rigseal.collectors import claude_code, codex, cursor, devin, gemini, shared, vscode

COLLECTORS = [claude_code.collect, codex.collect, cursor.collect, gemini.collect, devin.collect, vscode.collect, shared.collect]
AGENTS_OF = {
    claude_code.collect: (claude_code.AGENT,),
    codex.collect: (codex.AGENT,),
    cursor.collect: (cursor.AGENT,),
    gemini.collect: (gemini.AGENT,),
    devin.collect: (devin.AGENT,),
    vscode.collect: (vscode.VSCODE, vscode.COPILOT),
    shared.collect: (shared.AGENT,),
}
