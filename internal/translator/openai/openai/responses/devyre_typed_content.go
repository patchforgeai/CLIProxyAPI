package responses

import (
	"strings"

	"github.com/tidwall/gjson"
)

// contentPiece is one run of a Chat Completions reply's content: text, or the model's thinking.
type contentPiece struct {
	thinking bool
	text     string
}

// contentPieces reads a reply's content: one string, or the typed parts some providers send
// (Mistral's reasoning models: {"type":"thinking","thinking":[{"type":"text","text":"..."}]} beside
// {"type":"text","text":"..."}), which were written out as raw JSON. A part of a kind this does not
// know stays as the provider wrote it. Upstream's c3a6c7416 does the same.
func contentPieces(content gjson.Result) []contentPiece {
	if !content.Exists() || content.Type == gjson.Null {
		return nil
	}
	if !content.IsArray() {
		if text := content.String(); text != "" {
			return []contentPiece{{text: text}}
		}
		return nil
	}
	var pieces []contentPiece
	add := func(thinking bool, text string) {
		if text == "" {
			return
		}
		if n := len(pieces); n > 0 && pieces[n-1].thinking == thinking {
			pieces[n-1].text += text
			return
		}
		pieces = append(pieces, contentPiece{thinking: thinking, text: text})
	}
	content.ForEach(func(_, part gjson.Result) bool {
		switch {
		case part.Type == gjson.String:
			add(false, part.String())
		case part.Get("type").String() == "text", part.Get("type").String() == "output_text":
			add(false, part.Get("text").String())
		case part.Get("type").String() == "thinking", part.Get("type").String() == "reasoning":
			add(true, thinkingPartText(part))
		default:
			add(false, part.Raw)
		}
		return true
	})
	return pieces
}

// thinkingPartText is a thinking part's text, under whichever name the provider gives it, as one
// string or as a list of text parts.
func thinkingPartText(part gjson.Result) string {
	for _, name := range []string{"thinking", "reasoning", "reasoning_content", "text"} {
		value := part.Get(name)
		if value.Type == gjson.String && value.String() != "" {
			return value.String()
		}
		if value.IsArray() {
			var text strings.Builder
			value.ForEach(func(_, item gjson.Result) bool {
				if item.Type == gjson.String {
					text.WriteString(item.String())
				} else {
					text.WriteString(item.Get("text").String())
				}
				return true
			})
			if text.Len() > 0 {
				return text.String()
			}
		}
	}
	return ""
}
