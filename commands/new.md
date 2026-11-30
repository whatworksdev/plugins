---
description: What's new and tried for the tools and models you follow.
argument-hint: "[subjects, e.g. claude-code mcp]"
---

Call the WhatWorks `whats_new` tool. If the user named subjects ($ARGUMENTS), pass them as subject slugs (use `list_subjects` if unsure); otherwise let it use the subjects they follow. Present the results as a short list: title, kind, how many days ago, and one line on why it matters. Offer to open any of them with `get_topic` (it reads a WhatWorks thread; the API calls it a topic). Without a sign-in the list is the public one; activity on followed threads needs the signed-in connection, so if the server says the connection is read-only, mention it in one line.
