<!-- QA_11X_BRIDGE_START -->
# QA 11X Thin-Repo Bridge (GitHub Copilot (VS Code))
Follow `AGENTS.md` and `.agents/` directives (stacks: `go, fastapi, react-frontend, bash-scripts`, lang: `auto`).
Language: Mirror the user's prompt language and README/CHANGELOG language; keep `.agents/` rules in concise English.
Rule Zero: execute tests in ephemeral Docker (`run_ephemeral_qa`), inspect AST first, never run auto `git push` (`QA-GIT-GATE-01`).
<!-- QA_11X_BRIDGE_END -->
