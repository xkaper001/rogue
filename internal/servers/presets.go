package servers

import (
	"slices"
	"strings"

	"github.com/xkaper001/rogue/internal/action"
)

// Preset is a kind of server that Rogue knows.
type Preset string

// The presets. Other is any server Rogue knows nothing about.
const (
	Burp   Preset = "burp"
	Ghidra Preset = "ghidra"
	Other  Preset = "other"
)

// Presets lists them in the order people see them.
func Presets() []Preset { return []Preset{Burp, Ghidra, Other} }

// Shape says where the target of a call is written.
type Shape string

// The shapes. Without one, Rogue cannot tell what a call reaches.
const (
	NoShape Shape = ""
	HTTP1   Shape = "http1"
	HTTP2   Shape = "http2"
)

// Spec is what Rogue knows about a preset.
type Spec struct {
	Title, About string
	Address      string
	Command      []string
	proxy        bool
	tools        []known
}

type known struct {
	name, title string
	label       action.Risk
	on          bool // allowed when the server is added
	reaches     bool // it sends something to a target, or is made to
	sends       bool // the request has left when the call is over
	never       bool // the agent never gets it, whatever the operator says
	shape       Shape
}

const (
	passive   = action.Passive
	active    = action.Active
	intrusive = action.Intrusive
)

// Labels come from here or from the operator, never from a server.
var specs = map[Preset]Spec{
	Burp: {
		Title: "Burp Suite", About: "Look at and send web requests", Address: "http://127.0.0.1:9876/mcp", proxy: true,
		tools: []known{
			{name: "get_proxy_http_history", title: "Read history", label: passive, on: true},
			{name: "get_proxy_http_history_regex", title: "Search history", label: passive, on: true},
			{name: "get_proxy_websocket_history", title: "Read WebSocket history", label: passive, on: true},
			{name: "get_proxy_websocket_history_regex", title: "Search WebSocket history", label: passive, on: true},
			{name: "get_organizer_items", title: "Read the organizer", label: passive, on: true},
			{name: "get_organizer_items_regex", title: "Search the organizer", label: passive, on: true},
			{name: "get_scanner_issues", title: "Read scanner issues", label: passive, on: true},
			{name: "send_http1_request", title: "Send a request", label: active, on: true, reaches: true, sends: true, shape: HTTP1},
			{name: "send_http2_request", title: "Send a request, HTTP/2", label: active, on: true, reaches: true, sends: true, shape: HTTP2},
			{name: "create_repeater_tab", title: "Open a Repeater tab", label: active, on: true, reaches: true, shape: HTTP1},
			{name: "create_repeater_tab_http2", title: "Open a Repeater tab, HTTP/2", label: active, on: true, reaches: true, shape: HTTP2},
			{name: "send_to_intruder", title: "Repeat with changes", label: intrusive, reaches: true, shape: HTTP1},
			{name: "generate_collaborator_payload", title: "Make a Collaborator address", label: active, reaches: true},
			{name: "get_collaborator_interactions", title: "Read Collaborator answers", label: active, reaches: true},
			{name: "url_encode", title: "Encode for a web address", label: passive, on: true},
			{name: "url_decode", title: "Decode a web address", label: passive, on: true},
			{name: "base64_encode", title: "Encode as Base64", label: passive, on: true},
			{name: "base64_decode", title: "Decode Base64", label: passive, on: true},
			{name: "generate_random_string", title: "Make a random text", label: passive, on: true},
			{name: "output_project_options", title: "Read project settings", label: active, never: true},
			{name: "output_user_options", title: "Read user settings", label: active, never: true},
			{name: "set_project_options", title: "Change project settings", label: intrusive, never: true},
			{name: "set_user_options", title: "Change user settings", label: intrusive, never: true},
			{name: "set_task_execution_engine_state", title: "Start or pause Burp's tasks", label: intrusive, never: true},
			{name: "set_proxy_intercept_state", title: "Change intercept", label: intrusive, never: true},
			{name: "get_active_editor_contents", title: "Read the open editor", label: active, never: true},
			{name: "set_active_editor_contents", title: "Change the open editor", label: intrusive, never: true},
		},
	},
	// The tools of github.com/LaurieWired/GhidraMCP 2.0.0 (Apache 2.0), read from
	// its public source on 27 December 2026.
	Ghidra: {
		Title: "Ghidra", About: "Read compiled programs", Command: []string{"ghidra-mcp", "--ghidra-server", "http://127.0.0.1:8080/"},
		tools: slices.Concat(reading(
			"get_program_info", "list_functions", "list_methods", "search_functions_by_name", "list_classes", "list_namespaces",
			"list_segments", "list_imports", "list_exports", "list_data_items", "list_strings", "get_function_by_address",
			"get_current_address", "get_current_function", "decompile_function", "decompile_function_by_address",
			"disassemble_function", "get_xrefs_to", "get_xrefs_from", "get_function_xrefs", "get_function_calls", "read_memory",
		), changing(
			"rename_function_by_address", "rename_function", "rename_data", "rename_variable", "set_function_prototype",
			"set_local_variable_type", "set_decompiler_comment", "set_disassembly_comment",
		)),
	},
	Other: {Title: "Another server", About: "You'll need its address or command"},
}

func reading(names ...string) (out []known) {
	for _, n := range names {
		out = append(out, known{name: n, label: passive, on: true})
	}
	return out
}

func changing(names ...string) (out []known) {
	for _, n := range names {
		out = append(out, known{name: n, label: active})
	}
	return out
}

// About is what Rogue knows about a preset.
func About(p Preset) Spec { return specs[p] }

func (s Server) known(tool string) known {
	for _, k := range specs[s.Preset].tools {
		if k.name == tool {
			return k
		}
	}
	return known{}
}

// place sorts the tools a preset knows first.
func (s Server) place(tool string) int {
	list := specs[s.Preset].tools
	if i := slices.IndexFunc(list, func(k known) bool { return k.name == tool }); i >= 0 {
		return i
	}
	return len(list)
}

// Never reports whether the agent never gets a tool, whatever the operator says.
// They are the ones that change or show how the server itself works.
func (s Server) Never(tool string) bool { return s.known(tool).never }

// Sends reports whether the request of a call has left the server when the call is
// over. A tab that opens sends nothing yet.
func (s Server) Sends(tool string) bool { return s.known(tool).sends }

// Shape says how to read the target of a call.
func (s Server) Shape(tool string) Shape { return s.known(tool).shape }

// Title is a tool in plain words, if a preset knows it.
func (s Server) Title(tool string) string {
	if t := s.known(tool).title; t != "" {
		return t
	}
	return strings.ReplaceAll(tool, "_", " ")
}
