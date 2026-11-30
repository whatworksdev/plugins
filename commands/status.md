---
description: Show whether the WhatWorks hooks are connected (optional) and which trials are open.
allowed-tools: Bash(node:*)
---

!`node "${CLAUDE_PLUGIN_ROOT}/scripts/whatworks.mjs" status`

Summarize this for the user in one or two sentences. "Not logged in" is a normal state, not a problem: searching and reading work without it; writing (trials, reports, votes, replies) and Verified trials need `/whatworks:login`. Mention it only if they want to write.
