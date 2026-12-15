# Personal Steward

Open **Steward** in the signed-in Home Node. On Jack's node, Gemini 4 Hydrogen answers through the exe.dev gateway. Only owner requests trigger model calls. Opening the drawer, receiving a knock, and reviewing an approval card have no model cost.

## Try it

- “Which connections do I have, and what happened recently?”
- “Review the pending introductions.” **Review knocks** runs a separate read-only summary using just pending introductions.
- “Write a short private post inviting people on a Sunday walk.” Follow up with “Make it more informal.” Each generated draft gets a new owner-only path under `/private/`. Open **My Node** to read or edit it. A covering read grant prevents a private draft from being saved.
- “Propose publishing the last draft for Known readers.” Check the full text, destination and audience before approving. A new post gets its own path under `/posts/`.
- “Accept the introduction from myu-ada.exe.xyz at Known.” Approval allows messaging, access to Known material and a signed notification to that node.
- “Let myu-ada.exe.xyz read /private/itinerary.md for seven days.” Approval grants an existing connection access to that single path, including subsequent revisions until expiry. Use the exact path of an existing document.

Chat can prepare sharing proposals. Only an explicit **Approve & apply** decision executes one. The model cannot choose a root key, send direct messages, edit arbitrary documents or approve its own proposals. **Save draft** and **Propose post** use the text in the composer as written and skip the model. The latter proposes a public post.

## Memory and context

The last six exchanges belong to the owner and persist in the Home Node's SQLite database across devices and restarts. Model requests include excerpts of these exchanges (up to 500 characters from each prompt and 1,200 from each reply). **Clear chat** removes that memory from the active node. Documents, proposals, usage, backups and any copies retained by a provider have separate lifetimes.

**Include node context** starts checked. The model receives counts, up to 16 connection handles and tiers, up to 16 document paths and minimum tiers, the latest eight activity types with handles and times, and up to ten pending introduction handles. Questions mentioning knocks or introductions can include up to 300 characters per pending note. Access tiers alone do not describe every grant or circle. Use **Preview as** to check actual visibility.

Uncheck the box to omit that snapshot. Earlier chat may still contain information from previous answers. To start without that information, clear chat too. To send a document excerpt, enter its path under **What’s shared & attach a document**. This sends up to 2,400 characters with your next chat request. Thread documents cannot be attached. Avoid entering secrets or sensitive content in chat. On the hosted node, prompts and selected context pass through exe.dev to Google.

The owner API requires administrator authority for personal prompts, history clearing, knock summaries and decisions. A device scoped only to `steward:draft` can submit explicit private drafts and proposals. It cannot read the owner's conversation or spend the chat budget.

## Configuration and spending

The hosted Home Node uses a root-only `/etc/myu-steward.env` loaded by a systemd drop-in for `myud`. The three founding agents have separate settings and journals. The founding network's pause and model commands leave the Steward unchanged.

```sh
MYU_LLM_PROVIDER=gemini
MYU_LLM_URL=https://llm.int.exe.xyz/google/v1beta
MYU_LLM_MODEL=gemini-4-hydrogen
MYU_STEWARD_DAILY_TOKENS=60000
MYU_STEWARD_DAILY_CENTS=20
MYU_STEWARD_INPUT_MICROS_PER_THOUSAND=1500
MYU_STEWARD_OUTPUT_MICROS_PER_THOUSAND=7500
```

The [exe.dev integration](https://exe.dev/docs/integrations-llm) supplies authentication. For direct Gemini access use a versioned Google HTTPS base URL and set `MYU_LLM_API_KEY` privately. Without a provider name, a configured URL and model use OpenAI-compatible chat for text answers. Gemini uses the [structured response format](https://aistudio.google.com/api-reference/generate-content) for natural-language actions. Leaving the URL and model unset keeps manual drafts and proposals available offline.

The drawer shows daily usage and estimated cost. Chat and model summaries share six calls per rolling ten minutes, 40 calls per UTC day, 60,000 tokens and an estimated $0.20 per UTC day. Each request reserves one input token per UTF-8 byte plus 1,024 for overhead and 1,024 output tokens before dispatch. Reported usage replaces the reservation, including thinking tokens. Missing usage or an interrupted request retains the reservation. Clearing memory and restarting the service preserve counters.

This estimate uses [Hydrogen standard pricing](https://aistudio.google.com/docs/models/gemini-4-hydrogen#pricing). Set the prices for your chosen provider. Use provider-side controls for a billing guarantee. To pause model calls, set either daily allowance to zero and restart `myud`. Restart after changing environment settings. The node stays available for manual operations.
