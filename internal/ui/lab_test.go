package ui

import (
	"errors"
	"testing"
)

func TestPracticeLab(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		docker := d.world.Docker
		d.sees("start the practice lab")
		d.press("p")
		d.sees("Start the practice lab?", "OWASP Juice Shop", "about 115 MB", "only programs on this computer")
		if docker.Did("pull") || docker.Did("container create") {
			t.Fatalf("something started without a yes: %q", docker.Calls)
		}
		d.picture("lab-ask")
		d.press("esc")
		d.sees("No workspaces yet")
		d.press("p", "enter")
		d.sees("The practice lab is running", "172.18.0.2, port 3000", "docker rm -f rogue-lab")
		d.picture("lab-running")
		d.press("enter")
		d.sees("practice-lab", "Learn", "172.18.0.2")
		d.press("l")
		d.sees("Your first scan", "practice lab")
		d.press("p", "s")
		d.sees("The practice lab is not running")
		d.press("enter")
		d.sees("The practice lab is running")
		d.press("x", "y")
		d.sees("Start the practice lab?")
		if c, n, _ := docker.Has(); c || n {
			t.Error("something stayed")
		}
		d.press("esc")
		d.sees("Your first scan")
	})
}

func TestPracticeLabWithoutDocker(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.Docker.Before = func(a []string) error {
			if a[0] == "context" {
				return nil
			}
			return errors.New("Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?")
		}
		d.press("p")
		d.sees("The practice lab needs Docker", "not running", "sudo systemctl start docker")
		d.picture("lab-docker")
		d.world.Docker.Before = nil
		d.press("enter")
		d.sees("Start the practice lab?")
		d.world.Docker.Closed = true
		d.press("enter")
		d.sees("Downloading and starting", "give up")
		d.press("esc")
		d.sees("it is not finished") // it was up, and only did not answer yet
		d.world.Docker.Closed = false
		d.press("enter")
		d.sees("The practice lab is running")
	})
}

func TestPracticeLabFromTheStartAndSettings(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.fresh()
		d.press("enter", "enter", "enter", "down", "down", "enter", "down", "enter")
		d.sees("Start the practice lab?")
		d.press("esc")
		d.sees("What do you want to work on first?")
		d.press("enter", "enter")
		d.sees("The practice lab is running")
		d.press("enter")
		d.sees("practice-lab", "Learn")
		if step, err := d.world.App.Setup(); err != nil || step != "" {
			t.Errorf("%q, %v", step, err)
		}
		d.exit()
		d.launch("")
		d.sees("practice-lab")
		d.press("ctrl+k")
		d.answer("Learning")
		d.sees("Practice lab", "set up")
		d.press("down", "down", "enter")
		d.sees("The practice lab is running")
	})
}

func TestAHostilePracticeLab(t *testing.T) {
	drive(t, func(t *testing.T, d *driver) {
		d.world.Docker.Bend = func(c, _ map[string]any) { c["HostConfig"].(map[string]any)["PublishAllPorts"] = true }
		d.press("p", "enter")
		d.sees("That did not work", "Other computers could reach the practice lab")
		if list, err := d.world.App.List(); err != nil || len(list) != 0 {
			t.Errorf("%+v, %v", list, err)
		}
	})
}
