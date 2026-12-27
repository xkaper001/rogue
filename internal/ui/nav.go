package ui

// The lists under "Case".
const (
	navFindings  = "Findings"
	navEvidence  = "Evidence"
	navTimeline  = "Timeline"
	navGraph     = "Graph"
	navChecklist = "Checklist"
	navReport    = "Report"
	navScope     = "Scope"
	navVPN       = "VPN"
	navServers   = "MCP servers"
	navJobs      = "Jobs"
	navWork      = "Overview" // of what an agent does alone
)

// navigation leaves out the VPN and the servers if there are none. Search can add one.
func (w *work) navigation() []string {
	var out []string
	if w.alone() && w.snap.Away != nil {
		out = append(out, navWork)
	}
	out = append(out, navFindings, navEvidence, navTimeline, navGraph, navChecklist, navReport, navScope)
	if w.snap.VPN != nil {
		out = append(out, navVPN)
	}
	if len(w.snap.Servers) > 0 {
		out = append(out, navServers)
	}
	return append(out, navJobs)
}
