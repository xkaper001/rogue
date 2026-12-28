package providers

// Service is one whose address Rogue knows, so that nobody has to look it up.
type Service struct{ Name, Address string }

// Online are services on the internet. Each address is the one that the service
// gives in its own documentation, see docs/05-agent-and-decisions.md. A key is
// sent there, so never add one from memory.
var Online = []Service{
	{"OpenRouter", "https://openrouter.ai/api/v1"},
	{"OpenAI", "https://api.openai.com/v1"},
	{"Groq", "https://api.groq.com/openai/v1"},
	{"Experiential Labs", "https://api.experientiallabs.ai/v1"},
	{"Vercel AI Gateway", "https://ai-gateway.vercel.sh/v1"},
	{"Mistral", "https://api.mistral.ai/v1"},
	{"Together", "https://api.together.ai/v1"},
	{"DeepInfra", "https://api.deepinfra.com/v1/openai"},
}

// Here are programs that run a model on this computer, at the address they use
// unless that was changed.
var Here = []Service{
	{"Ollama", "http://localhost:11434/v1"},
	{"LM Studio", "http://localhost:1234/v1"},
}
