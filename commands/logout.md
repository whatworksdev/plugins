---
description: Disconnect the WhatWorks hooks on this machine.
allowed-tools: Bash(node:*)
---

!`node "${CLAUDE_PLUGIN_ROOT}/scripts/whatworks.mjs" logout`

Tell the user it's done and that they can also revoke the device on their WhatWorks account page.
