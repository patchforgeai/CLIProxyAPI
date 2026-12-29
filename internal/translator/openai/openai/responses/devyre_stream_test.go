package responses

import (
	"context"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

const devyreStreamRequest = `{"model":"m","stream":true,"input":"hi","tools":[{"type":"function","name":"one"},{"type":"function","name":"two"}]}`

// devyreStream runs a provider's chunks through the translator and returns the events it sent, by
// type and in order.
func devyreStream(t *testing.T, chunks ...string) []gjson.Result {
	t.Helper()
	var param any
	var events []gjson.Result
	for _, chunk := range append(chunks, "[DONE]") {
		for _, out := range ConvertOpenAIChatCompletionsResponseToOpenAIResponses(context.Background(), "m", []byte(devyreStreamRequest), []byte(devyreStreamRequest), []byte("data: "+chunk), &param) {
			for _, line := range strings.Split(string(out), "\n") {
				if data, found := strings.CutPrefix(line, "data: "); found {
					events = append(events, gjson.Parse(data))
				}
			}
		}
	}
	return events
}

func devyreOfType(events []gjson.Result, kind string) []gjson.Result {
	var of []gjson.Result
	for _, event := range events {
		if event.Get("type").String() == kind {
			of = append(of, event)
		}
	}
	return of
}

func devyreChunk(delta, finish string) string {
	return `{"id":"c1","created":1,"choices":[{"index":0,"delta":` + delta + `,"finish_reason":` + finish + `}]}`
}

// Two calls whose provider sends no index are two calls, each with its own arguments.
func TestDevyreToolCallsWithoutAnIndexStayApart(t *testing.T) {
	events := devyreStream(t,
		devyreChunk(`{"tool_calls":[{"id":"a","function":{"name":"one","arguments":"{\"x\""}}]}`, "null"),
		devyreChunk(`{"tool_calls":[{"function":{"arguments":":1}"}}]}`, "null"),
		devyreChunk(`{"tool_calls":[{"id":"b","function":{"name":"two","arguments":"{\"y\":2}"}}]}`, "null"),
		devyreChunk(`{}`, `"tool_calls"`))
	items := devyreOfType(events, "response.output_item.done")
	if len(items) != 2 {
		t.Fatalf("done items = %d, want 2: %v", len(items), items)
	}
	for i, want := range []struct{ id, name, args string }{{"a", "one", `{"x":1}`}, {"b", "two", `{"y":2}`}} {
		item := items[i].Get("item")
		if item.Get("call_id").String() != want.id || item.Get("name").String() != want.name || item.Get("arguments").String() != want.args {
			t.Errorf("item %d = %s, want %+v", i, item.Raw, want)
		}
	}
	if done := devyreOfType(events, "response.completed"); len(done) != 1 || len(done[0].Get("response.output").Array()) != 2 {
		t.Errorf("completed = %v", done)
	}
}

// A provider that says finish_reason before a call's last arguments: the call is done once, whole.
func TestDevyreAnEarlyFinishReasonWaitsForTheArguments(t *testing.T) {
	events := devyreStream(t,
		devyreChunk(`{"tool_calls":[{"index":0,"id":"a","function":{"name":"one","arguments":"{\"x\""}}]}`, `"tool_calls"`),
		devyreChunk(`{"tool_calls":[{"index":0,"function":{"arguments":":1}"}}]}`, "null"),
		devyreChunk(`{}`, `"tool_calls"`))
	items := devyreOfType(events, "response.output_item.done")
	if len(items) != 1 || items[0].Get("item.arguments").String() != `{"x":1}` {
		t.Fatalf("done items = %v, want one with the whole arguments", items)
	}
	last := -1
	for i, event := range events {
		switch event.Get("type").String() {
		case "response.function_call_arguments.delta":
			last = i
		case "response.function_call_arguments.done":
			if last > i || last < 0 {
				t.Errorf("done at %d, the last delta at %d", i, last)
			}
			last = len(events)
		}
	}
}

// Typed content parts are thinking and text, never raw JSON; a part of another kind stays as it came.
func TestDevyreTypedContentPartsAreThinkingAndText(t *testing.T) {
	events := devyreStream(t,
		devyreChunk(`{"content":[{"type":"thinking","thinking":[{"type":"text","text":"hm"}]}]}`, "null"),
		devyreChunk(`{"content":[{"type":"text","text":"Hi "},"there"]}`, "null"),
		devyreChunk(`{}`, `"stop"`))
	output := devyreOfType(events, "response.completed")[0].Get("response.output").Array()
	if len(output) != 2 || output[0].Get("type").String() != "reasoning" || output[0].Get("summary.0.text").String() != "hm" ||
		output[1].Get("content.0.text").String() != "Hi there" {
		t.Fatalf("output = %v", output)
	}

	whole := ConvertOpenAIChatCompletionsResponseToOpenAIResponsesNonStream(context.Background(), "m", []byte(devyreStreamRequest), []byte(devyreStreamRequest),
		[]byte(`{"id":"c1","created":1,"choices":[{"index":0,"message":{"role":"assistant","content":[{"type":"thinking","thinking":"hm"},{"type":"text","text":"Hi"},{"type":"other","x":1}]},"finish_reason":"stop"}]}`), nil)
	if got := gjson.GetBytes(whole, "output.0.summary.0.text").String(); got != "hm" {
		t.Errorf("thinking = %q in %s", got, whole)
	}
	if got := gjson.GetBytes(whole, "output.1.content.0.text").String(); got != `Hi{"type":"other","x":1}` {
		t.Errorf("text = %q in %s", got, whole)
	}
}
