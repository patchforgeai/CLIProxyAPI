package logging

import (
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// devyre: the router's log names no account's address (devyre/README.md, "The log names no
// address"). A token file is named for its account's address (claude-<address>.json) and that name
// is the credential's ID, so the upstream's lines carry it everywhere: the watcher's, the
// selector's, the conductor's, a path in a wrapped error. Every line passes LogFormatter.Format,
// whatever its level, debug included, and that writes it through Redact: each name of a
// credential the conductor knows (its ID, its file's name and path, each address its file holds)
// becomes the credential's label, its provider and index ("claude 3f9a61c0e4b2d817", as the
// sign-in lines name it), and any address left (a credential not loaded yet, or long gone, named
// in a wrapped error) becomes AddressMark. The names are of the credentials the conductor holds
// (NameCredential, CredentialGone), so the mapping is the conductor's, kept as it loads and
// unloads them.

// AddressMark stands in a line for an address that no known credential's name covered.
const AddressMark = "<address>"

// goneKept is how many credentials that unloaded keep their names replaced by their label: lines
// about one follow its unloading (its removal's, the watcher's, a wrapped error's).
const goneKept = 256

// shortestName: a name shorter than this is never replaced; nor is a bare word (namesInLines),
// so a credential named for its provider alone never turns every mention of the provider into
// its label.
const shortestName = 6

// addressPattern is an address, as written or as a URL carries it (%40). A domain ends in
// letters, so a module's version (name@v1.2.3) is none; a file named for one
// (claude-<address>.json) is taken whole.
var addressPattern = regexp.MustCompile(`[A-Za-z0-9._%+\-]+(?:@|%40)(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}`)

type credentialNames struct {
	label string
	names []string
}

var redaction struct {
	mu    sync.Mutex
	known map[string]credentialNames
	// gone holds the keys of credentials that unloaded, oldest first.
	gone []string
	// replacer is read by every line without a lock; nil while no name is known.
	replacer atomic.Pointer[strings.Replacer]
}

// NameCredential has every line that names the credential `key` by one of `names` (its ID, its
// file's name or path, an address it holds) name it by `label` instead, from now on. Names are
// replaced as written and in the forms a line carries them: lower-cased (an ID on Windows), with
// forward slashes, quoted (a Windows path in a quoted field) and URL-escaped.
func NameCredential(key, label string, names ...string) {
	key = strings.TrimSpace(key)
	if key == "" || strings.TrimSpace(label) == "" {
		return
	}
	forms := namesInLines(names)
	redaction.mu.Lock()
	defer redaction.mu.Unlock()
	if gone := indexOf(redaction.gone, key); gone >= 0 {
		redaction.gone = append(redaction.gone[:gone], redaction.gone[gone+1:]...)
	}
	if known, ok := redaction.known[key]; ok && known.label == label && equalNames(known.names, forms) {
		return
	}
	if redaction.known == nil {
		redaction.known = make(map[string]credentialNames)
	}
	redaction.known[key] = credentialNames{label: label, names: forms}
	rebuildRedaction()
}

// CredentialGone: the credential `key` unloaded. Its names stay replaced, for the lines about it
// that follow, until goneKept others have gone since.
func CredentialGone(key string) {
	key = strings.TrimSpace(key)
	redaction.mu.Lock()
	defer redaction.mu.Unlock()
	if _, ok := redaction.known[key]; !ok || indexOf(redaction.gone, key) >= 0 {
		return
	}
	redaction.gone = append(redaction.gone, key)
	if len(redaction.gone) <= goneKept {
		return
	}
	delete(redaction.known, redaction.gone[0])
	redaction.gone = redaction.gone[1:]
	rebuildRedaction()
}

// AddressesIn lists the addresses `text` holds, for a credential's names.
func AddressesIn(text string) []string {
	if !mayHoldAddress(text) {
		return nil
	}
	return addressPattern.FindAllString(text, -1)
}

// Redact is `line` naming no address: each known credential's names replaced by its label, then
// any address left by AddressMark.
func Redact(line string) string {
	if replacer := redaction.replacer.Load(); replacer != nil {
		line = replacer.Replace(line)
	}
	if !mayHoldAddress(line) {
		return line
	}
	return addressPattern.ReplaceAllLiteralString(line, AddressMark)
}

func mayHoldAddress(text string) bool {
	return strings.IndexByte(text, '@') >= 0 || strings.Contains(text, "%40")
}

// rebuildRedaction makes the replacer from the known names; the caller holds redaction.mu. A
// name two credentials share (one address signed in to two providers) names neither: it becomes
// AddressMark. Longer names go first, so a path is replaced whole before the file's name in it.
func rebuildRedaction() {
	labels := make(map[string]string)
	for _, known := range redaction.known {
		for _, name := range known.names {
			if other, taken := labels[name]; taken && other != known.label {
				labels[name] = AddressMark
				continue
			}
			labels[name] = known.label
		}
	}
	if len(labels) == 0 {
		redaction.replacer.Store(nil)
		return
	}
	names := make([]string, 0, len(labels))
	for name := range labels {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if len(names[i]) != len(names[j]) {
			return len(names[i]) > len(names[j])
		}
		return names[i] < names[j]
	})
	pairs := make([]string, 0, 2*len(names))
	for _, name := range names {
		pairs = append(pairs, name, labels[name])
	}
	redaction.replacer.Store(strings.NewReplacer(pairs...))
}

// namesInLines is each name in every form a line may carry it, sorted and without repeats.
func namesInLines(names []string) []string {
	seen := make(map[string]struct{})
	for _, name := range names {
		name = strings.TrimSpace(name)
		if len(name) < shortestName || !strings.ContainsAny(name, `@./\`) {
			continue
		}
		for _, form := range []string{name, strings.ToLower(name)} {
			quoted := strconv.Quote(form)
			for _, written := range []string{
				form,
				strings.ReplaceAll(form, `\`, "/"),
				quoted[1 : len(quoted)-1],
				url.PathEscape(form),
				url.QueryEscape(form),
			} {
				seen[written] = struct{}{}
			}
		}
	}
	forms := make([]string, 0, len(seen))
	for form := range seen {
		forms = append(forms, form)
	}
	sort.Strings(forms)
	return forms
}

func equalNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func indexOf(keys []string, key string) int {
	for i, each := range keys {
		if each == key {
			return i
		}
	}
	return -1
}
