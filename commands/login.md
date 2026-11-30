---
description: Sign in to WhatWorks (one-time): needed to start a trial, report, vote or reply; also lets the hooks verify your trials.
allowed-tools: Bash(node:*)
---

Run the WhatWorks device login. Step 1 printed the link and code just now:

!`node "${CLAUDE_PLUGIN_ROOT}/scripts/whatworks.mjs" login --start`

Show the user the link and the code right away (the browser may already have opened) and ask them to approve it. Then run `node "${CLAUDE_PLUGIN_ROOT}/scripts/whatworks.mjs" login --finish` with the Bash tool: it waits until they approve (up to the code's expiry) and prints who they are connected as. Summarize the result in one sentence. If step 1 printed an error instead of a link, say so and stop.

Say once that searching and reading need no sign-in; this login is for writing (start a trial, report, vote, comment, post) and lets the hooks make trials Verified. After signing in, the first WhatWorks write call may say "Not connected"; repeating it usually works. If it keeps failing, run `/mcp`, pick `whatworks` and choose Reconnect (not Authenticate).

Then say once: `/whatworks:init` adds a short note (to `~/.claude/rules/` for all your projects, or to one project's `CLAUDE.md`) so your agent looks WhatWorks up on its own; it asks before writing.
