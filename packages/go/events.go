package agentgateway

// StreamEventType discriminates StreamEvent variants.
type StreamEventType string

const (
	EventTypeStart         StreamEventType = "start"
	EventTypeThinkingDelta StreamEventType = "thinking_delta"
	EventTypeTextDelta     StreamEventType = "text_delta"
	EventTypeToolCallDelta StreamEventType = "tool_call_delta"
	EventTypeToolCall      StreamEventType = "tool_call"
	EventTypeUsage         StreamEventType = "usage"
	EventTypeDone          StreamEventType = "done"
	EventTypeError         StreamEventType = "error"
)

// StreamEvent is the normalised union of all streaming inference events.
// Fields populated depend on Type, matching spec/schemas/stream-event.schema.json.
type StreamEvent struct {
	Type        StreamEventType `json:"type"`
	TimestampMs int64           `json:"timestampMs"`
	ElapsedMs   int64           `json:"elapsedMs"`
	Provider    ProviderId      `json:"provider"`
	Model       string          `json:"model"`

	// StartEvent fields
	AuthMode  AuthMode `json:"authMode,omitempty"`
	RequestID string   `json:"requestId,omitempty"`

	// ThinkingDeltaEvent / TextDeltaEvent fields
	Delta string `json:"delta,omitempty"`

	// Shared optional block/tool index
	Index *int `json:"index,omitempty"`

	// ToolCallDeltaEvent fields
	ID             string `json:"id,omitempty"`
	Name           string `json:"name,omitempty"`
	ArgumentsDelta string `json:"argumentsDelta,omitempty"`

	// ToolCallEvent fields
	ToolCall *ToolCall `json:"toolCall,omitempty"`

	// UsageEvent fields
	Usage *PartialUsageMetrics `json:"usage,omitempty"`

	// DoneEvent fields
	FinishReason FinishReason   `json:"finishReason,omitempty"`
	DoneUsage    *UsageMetrics  `json:"-"`
	Timing       *TimingMetrics `json:"timing,omitempty"`

	// ErrorEvent fields
	Error *GatewayClientError `json:"error,omitempty"`
}

// EventFactory stamps consistent timing and provider metadata onto StreamEvents.
type EventFactory struct {
	StartedAtMs int64
	provider    ProviderId
	model       string
	clock       ClockFn
}

// NewEventFactory creates an EventFactory anchored at the current clock timestamp.
func NewEventFactory(provider ProviderId, model string, clock ClockFn) *EventFactory {
	clk := resolveClock(clock)
	return &EventFactory{
		StartedAtMs: clk(),
		provider:    provider,
		model:       model,
		clock:       clk,
	}
}

// Elapsed returns milliseconds elapsed since StartedAtMs.
func (f *EventFactory) Elapsed() int64 {
	d := f.clock() - f.StartedAtMs
	if d < 0 {
		return 0
	}
	return d
}

func (f *EventFactory) base(eventType StreamEventType) StreamEvent {
	now := f.clock()
	elapsed := now - f.StartedAtMs
	if elapsed < 0 {
		elapsed = 0
	}
	return StreamEvent{
		Type:        eventType,
		TimestampMs: now,
		ElapsedMs:   elapsed,
		Provider:    f.provider,
		Model:       f.model,
	}
}

// Start creates a start StreamEvent.
func (f *EventFactory) Start(authMode AuthMode, requestID string) StreamEvent {
	ev := f.base(EventTypeStart)
	ev.AuthMode = authMode
	ev.RequestID = requestID
	return ev
}

// ThinkingDelta creates a thinking_delta StreamEvent.
func (f *EventFactory) ThinkingDelta(delta string, index *int) StreamEvent {
	ev := f.base(EventTypeThinkingDelta)
	ev.Delta = delta
	ev.Index = index
	return ev
}

// TextDelta creates a text_delta StreamEvent.
func (f *EventFactory) TextDelta(delta string, index *int) StreamEvent {
	ev := f.base(EventTypeTextDelta)
	ev.Delta = delta
	ev.Index = index
	return ev
}

// ToolCallDelta creates a tool_call_delta StreamEvent.
func (f *EventFactory) ToolCallDelta(index int, id, name, argumentsDelta string) StreamEvent {
	idx := index
	ev := f.base(EventTypeToolCallDelta)
	ev.Index = &idx
	ev.ID = id
	ev.Name = name
	ev.ArgumentsDelta = argumentsDelta
	return ev
}

// ToolCall creates a tool_call StreamEvent.
func (f *EventFactory) ToolCall(tc ToolCall, index *int) StreamEvent {
	copied := tc
	ev := f.base(EventTypeToolCall)
	ev.ToolCall = &copied
	ev.Index = index
	return ev
}

// Usage creates a usage StreamEvent.
func (f *EventFactory) Usage(patch PartialUsageMetrics) StreamEvent {
	copied := patch
	ev := f.base(EventTypeUsage)
	ev.Usage = &copied
	return ev
}

// Done creates a done StreamEvent.
func (f *EventFactory) Done(finishReason FinishReason, usage *UsageMetrics, timing *TimingMetrics) StreamEvent {
	ev := f.base(EventTypeDone)
	ev.FinishReason = finishReason
	if usage != nil {
		u := *usage
		ev.DoneUsage = &u
		ev.Usage = UsageToPartial(u)
	}
	if timing != nil {
		t := *timing
		ev.Timing = &t
	}
	return ev
}

// Error creates an error StreamEvent.
func (f *EventFactory) Error(err *GatewayClientError) StreamEvent {
	ev := f.base(EventTypeError)
	ev.Error = err
	return ev
}

// EventIterator provides a pull-based iterator over a StreamEvent channel.
type EventIterator struct {
	ch      <-chan StreamEvent
	current StreamEvent
	err     error
	done    bool
}

// NewEventIterator wraps a StreamEvent channel in a pull-based iterator.
func NewEventIterator(ch <-chan StreamEvent) *EventIterator {
	return &EventIterator{ch: ch}
}

// Next advances to the next StreamEvent. It returns false when the stream ends.
func (it *EventIterator) Next() bool {
	if it.done {
		return false
	}
	ev, ok := <-it.ch
	if !ok {
		it.done = true
		return false
	}
	it.current = ev
	if ev.Type == EventTypeError && ev.Error != nil {
		it.err = ev.Error
	}
	return true
}

// Event returns the most recently read StreamEvent.
func (it *EventIterator) Event() StreamEvent {
	return it.current
}

// Err returns any GatewayClientError emitted by an error event on the stream.
func (it *EventIterator) Err() error {
	return it.err
}
