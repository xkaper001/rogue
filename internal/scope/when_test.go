package scope

import (
	"testing"
	"time"
)

func TestAllowed(t *testing.T) {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Skip(err)
	}
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, paris)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	office := &Hours{Days: Weekdays(time.Monday, time.Friday), Start: 9 * time.Hour, End: 17 * time.Hour, Location: paris}
	night := &Hours{Days: Weekdays(time.Friday), Start: 22 * time.Hour, End: 6 * time.Hour, Location: paris}
	always := &Hours{Days: Weekdays(0, 1, 2, 3, 4, 5, 6), End: 24 * time.Hour, Location: paris}
	last := at("2027-01-16 00:00") // the end of 15 January

	tests := []struct {
		name  string
		terms Terms
		now   string
		ok    bool
		until string
	}{
		{"no limits", Terms{Permission: OwnLab}, "2027-01-04 03:00", true, ""},
		{"no permission", Terms{Permission: NoPermission}, "2027-01-04 10:00", false, ""},
		{"never answered", Terms{}, "2027-01-04 10:00", false, ""},
		{"before the last day ends", Terms{Permission: Client, Expires: last}, "2027-01-15 23:59", true, "2027-01-16 00:00"},
		{"expired", Terms{Permission: Client, Expires: last}, "2027-01-16 00:00", false, ""},
		{"office hours", Terms{Permission: Client, Hours: office}, "2027-01-04 09:00", true, "2027-01-04 17:00"},
		{"closing time", Terms{Permission: Client, Hours: office}, "2027-01-04 17:00", false, ""},
		{"wrong day", Terms{Permission: Client, Hours: office}, "2027-01-05 10:00", false, ""},
		{"after midnight", Terms{Permission: Client, Hours: night}, "2027-01-09 05:00", true, "2027-01-09 06:00"},
		{"night before it opens", Terms{Permission: Client, Hours: night}, "2027-01-08 05:00", false, ""},
		{"expiry inside hours", Terms{Permission: Client, Hours: office, Expires: at("2027-01-04 12:00")}, "2027-01-04 10:00", true, "2027-01-04 12:00"},
		{"every hour of every day", Terms{Permission: Client, Hours: always}, "2027-01-04 10:00", true, ""},
		{"always, with a last day", Terms{Permission: Client, Hours: always, Expires: last}, "2027-01-04 10:00", true, "2027-01-16 00:00"},
	}
	for _, tt := range tests {
		until, err := tt.terms.Allowed(at(tt.now))
		if (err == nil) != tt.ok {
			t.Errorf("%s: error = %v, want ok = %v", tt.name, err, tt.ok)
			continue
		}
		var want time.Time
		if tt.until != "" {
			want = at(tt.until)
		}
		if err == nil && !until.Equal(want) {
			t.Errorf("%s: until %v, want %v", tt.name, until, want)
		}
	}
}

func TestHoursOnClockChangeDay(t *testing.T) {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Skip(err)
	}
	// Clocks go forward at 02:00 on Sunday 28 March 2027.
	h := &Hours{Days: Weekdays(time.Sunday), Start: 9 * time.Hour, End: 17 * time.Hour, Location: paris}
	until, err := Terms{Permission: Client, Hours: h}.Allowed(time.Date(2027, 3, 28, 9, 30, 0, 0, paris))
	if err != nil || until.In(paris).Hour() != 17 {
		t.Errorf("until %v, %v; want 17:00 local time", until, err)
	}
}

func TestHoursCheck(t *testing.T) {
	ok := Hours{Days: Weekdays(time.Monday), Start: 9 * time.Hour, End: 17 * time.Hour, Location: time.UTC}
	if err := ok.Check(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Hours){
		"no days": func(h *Hours) { h.Days = 0 }, "no zone": func(h *Hours) { h.Location = nil },
		"empty": func(h *Hours) { h.End = h.Start }, "too late": func(h *Hours) { h.End = 25 * time.Hour },
		"negative": func(h *Hours) { h.Start = -time.Hour },
	} {
		h := ok
		change(&h)
		if h.Check() == nil {
			t.Errorf("%s: want an error", name)
		}
		if _, err := (Terms{Permission: Client, Hours: &h}).Allowed(time.Date(2027, 1, 4, 10, 0, 0, 0, time.UTC)); err == nil {
			t.Errorf("%s: broken hours must not allow testing", name)
		}
	}
}

func TestOpens(t *testing.T) {
	h := &Hours{Days: Weekdays(time.Monday, time.Tuesday), Start: 22 * time.Hour, End: 6 * time.Hour, Location: time.UTC}
	monday := time.Date(2027, 1, 4, 0, 0, 0, 0, time.UTC)
	terms := Terms{Permission: OwnLab, Hours: h}
	for _, c := range []struct {
		now, want time.Time
	}{
		{monday.Add(12 * time.Hour), monday.Add(22 * time.Hour)},
		{monday.Add(31 * time.Hour), monday.Add(46 * time.Hour)}, // after Monday's night
		{monday.Add(80 * time.Hour), monday.Add(7*24*time.Hour + 22*time.Hour)},
		{monday.Add(23 * time.Hour), time.Time{}}, // open already
	} {
		at, ok := terms.Opens(c.now)
		if !at.Equal(c.want) || ok == c.want.IsZero() {
			t.Errorf("%s: %s %v, want %s", c.now, at, ok, c.want)
		}
	}
	terms.Expires = monday.Add(20 * time.Hour)
	if at, ok := terms.Opens(monday.Add(12 * time.Hour)); ok {
		t.Errorf("it opens at %s, after the last day", at)
	}
	if _, ok := (Terms{Permission: NoPermission}).Opens(monday); ok {
		t.Error("nobody gave permission")
	}
}
