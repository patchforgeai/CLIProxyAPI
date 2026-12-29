package responses

import (
	"strings"

	translatorcommon "github.com/router-for-me/CLIProxyAPI/v8/internal/translator/common"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// The words the Claude translator puts in place of a tool's images, and before the ones it passes
// on (internal/translator/openai/claude): NormalizeOpenAIToolResultsTextOnly takes both out for a
// model that reads no images.
const (
	toolImageRelayNotice = "Images returned by the preceding tool call(s):"
	toolImagePlaceholder = "[Tool returned image content; the images follow in the next user message.]"
)

// relayToolImages moves the images of tool messages into a user message right after the run of tool
// messages they came in: the Chat Completions API takes text alone in a tool message, and refused
// the request once Codex had looked at an image. Upstream's d039fe22e does the same.
func relayToolImages(messages [][]byte) [][]byte {
	out := make([][]byte, 0, len(messages))
	var images [][]byte
	flush := func() {
		if len(images) == 0 {
			return
		}
		notice, _ := sjson.SetBytes([]byte(`{"type":"text","text":""}`), "text", toolImageRelayNotice)
		out = append(out, translatorcommon.SetRawArrayItems([]byte(`{"role":"user"}`), "content", append([][]byte{notice}, images...)))
		images = nil
	}
	for _, message := range messages {
		if gjson.GetBytes(message, "role").String() != "tool" {
			flush()
			out = append(out, message)
			continue
		}
		content := gjson.GetBytes(message, "content")
		if content.IsArray() {
			var texts []string
			found := false
			content.ForEach(func(_, part gjson.Result) bool {
				if part.Get("type").String() == "image_url" {
					images = append(images, []byte(part.Raw))
					found = true
				} else if text := part.Get("text").String(); text != "" {
					texts = append(texts, text)
				}
				return true
			})
			if found {
				text := strings.Join(texts, "\n")
				if text == "" {
					text = toolImagePlaceholder
				}
				message, _ = sjson.SetBytes(message, "content", text)
			}
		}
		out = append(out, message)
	}
	flush()
	return out
}
