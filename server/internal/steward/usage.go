package steward

import "context"

// ReplyTokenLimit includes reasoning tokens on Gemini. Founders reserve this
// many output tokens before dispatching a request.
const ReplyTokenLimit = 1024

// Usage is zero when a provider cannot account for a request. A non-nil
// generation error can still carry usage, e.g. a truncated reply.
type Usage struct {
	Input, Output int64
}

type MeteredModel interface {
	CompleteWithUsage(ctx context.Context, systemPrompt, userPrompt string) (string, Usage, error)
}

// Account for all non-prompt tokens at the output rate, including thinking.
// Inconsistent or missing metadata must never release the caller's reserve.
func reportedUsage(prompt, generated, total int64) Usage {
	if prompt <= 0 || generated < 0 || total <= prompt || total > 1<<30 || total-prompt < generated {
		return Usage{}
	}
	return Usage{Input: prompt, Output: total - prompt}
}
