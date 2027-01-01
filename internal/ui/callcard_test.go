package ui

import (
	"encoding/json"
	"strings"
	"testing"
)

func (d *driver) sent() (n int) {
	for _, c := range d.world.Server.Burp.Calls() {
		if strings.HasPrefix(c, "send_") {
			n++
		}
	}
	return n
}

func TestACallWaitsForTheOperator(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.guarded()
		d.addBurp()
		d.press("u", "y", "esc")
		in, err := json.Marshal(map[string]any{"server": "Burp Suite", "tool": "send_http1_request", "why": "to see the page",
			"input": map[string]any{"content": "GET /admin HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\n", "targetHostname": "10.0.0.5", "targetPort": 80, "usesHttps": false}})
		if err != nil {
			t.Fatal(err)
		}
		d.world.AI.Does("use_server_tool", string(in))
		d.press("a")
		d.answer("Look at the admin page")
		d.soon()
		d.sees("Approve this step?", "Burp Suite", "Send a request", `GET /admin HTTP/1.1\r\n`, `Host: 10.0.0.5\r\n`, "10.0.0.5 in scope", "through Rogue’s firewall")
		d.picture("step-call")
		if d.sent() > 0 {
			t.Fatal("it was sent without a yes")
		}
		if d.m.work.agent.Step.Always {
			t.Error("a call can be allowed for always")
		}
		d.press("tab", "tab")
		d.picture("step-call-open")
		d.press("e")
		d.sees("cannot be edited")
		d.press("d")
		d.soon()
		d.sees("Denied")
		if d.sent() > 0 {
			t.Error("it was sent after a no")
		}
	})
}

func TestTheOperatorStartsASuggestedCall(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.withAI()
		d.press("m", "down", "enter")
		d.addOther("send")
		d.press("space", "enter", "u", "y", "esc")
		d.world.AI.Does("use_server_tool", `{"server":"Helper","tool":"send","why":"to see","input":{"to":"10.0.0.5"}}`)
		d.press("a")
		d.answer("Look at it")
		d.soon()
		d.sees("It suggests", "Helper: send")
		if len(d.world.Server.Calls()) > 0 {
			t.Fatal("a suggestion ran by itself")
		}
		d.press("tab", "tab", "enter")
		d.sees("without the gateway?")
		d.press("y")
		d.sees("Use a server", `"to": "10.0.0.5"`, "outside Rogue’s firewall", "cannot tell what this tool of Helper would reach")
		d.picture("run-call")
		d.press("enter")
		d.sees("Rogue is not sure what this reaches")
		d.press("y")
		d.soon()
		d.sees("Helper: send is done")
		if n := len(d.world.Server.Calls()); n != 1 {
			t.Errorf("%d calls", n)
		}
	})
}
