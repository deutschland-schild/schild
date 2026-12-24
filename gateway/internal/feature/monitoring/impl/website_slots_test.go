package impl

import (
	"fmt"
	"testing"

	"github.com/deutschland-schild/schild/contract/websites"
	"github.com/deutschland-schild/schild/gateway/internal/core/modules"
)

func TestSlotsAndOther(t *testing.T) {
	var blocks []websites.Block
	for i := 0; i < 34; i++ {
		blocks = append(blocks, websites.Block{Addresses: []string{fmt.Sprintf("site%02d.example", i)}, Schild: true})
	}
	blocks = append(blocks, websites.Block{Addresses: []string{"legacy.example"}, Proxies: true, Off: true})
	blocks = append(blocks, websites.Block{Addresses: []string{":8080"}, Schild: true})
	running := modules.NewWebsitesOfConfig(websites.Input{Mode: websites.ModeIngress, Blocks: blocks})
	if running.Err != nil {
		t.Fatal(running.Err)
	}
	v := newWebsiteSlots(nil, running, websites.MaxTracked)
	tracked, other := 0, 0
	for _, slot := range v.slots {
		if slot == v.otherSlot {
			other++
		} else {
			tracked++
		}
	}
	if tracked != 32 || other != 3 || v.seen != 35 {
		t.Fatalf("tracked %d untracked %d protected %d", tracked, other, v.seen)
	}
	otherSlot := websites.MaxTracked
	for id, want := range map[string]int{"site00.example": 0, "site31.example": 31, "site32.example": otherSlot, "legacy.example": noSlot, "_any": otherSlot,
		websites.OtherSite: otherSlot, "unknown.example": noSlot, "": noSlot} {
		if slot := v.slotOf(id); slot != want {
			t.Errorf("%q: slot %d, want %d", id, slot, want)
		}
		if id != websites.OtherSite && v.slotToCount(id) != want {
			t.Errorf("%q counts in %d, want %d", id, v.slotToCount(id), want)
		}
		if v.tracked(id) != (want >= 0 && want < otherSlot) {
			t.Errorf("%q: tracked %v", id, v.tracked(id))
		}
	}
	if v.name(0) != "site00.example" || v.name(otherSlot) != websites.OtherSite {
		t.Fatal("slot names")
	}
	if n := testing.AllocsPerRun(100, func() { v.slotToCount("site00.example") }); n != 0 {
		t.Fatalf("slotToCount allocates: %v", n)
	}
}

func websitesOf(hosts ...string) *modules.WebsitesOfConfig {
	in := websites.Input{Mode: websites.ModeIngress}
	for _, h := range hosts {
		in.Blocks = append(in.Blocks, websites.Block{Addresses: []string{h}, Schild: true, Proxies: true})
	}
	return modules.NewWebsitesOfConfig(in)
}

// TestReloadKeepsSlots: a counter never moves to another website.
func TestReloadKeepsSlots(t *testing.T) {
	after := func(before *websiteSlots, hosts ...string) *websiteSlots {
		return newWebsiteSlots(before, websitesOf(hosts...), websites.MaxTracked)
	}
	a := after(nil, "a.example", "b.example")
	b := after(a, "neu.example", "b.example")
	if b.slotOf("b.example") != 1 || b.slotOf("neu.example") != 2 {
		t.Fatalf("slots: b %d, neu %d", b.slotOf("b.example"), b.slotOf("neu.example"))
	}
	// The website that is gone keeps its name for the buckets still open.
	if b.name(0) != "a.example" || b.slotOf("a.example") != noSlot {
		t.Fatalf("slot 0: %q, slot of a: %d", b.name(0), b.slotOf("a.example"))
	}
	if c := after(b, "a.example"); c.slotOf("a.example") != 0 {
		t.Fatalf("a website that comes back: slot %d", c.slotOf("a.example"))
	}
	var many []string
	for i := range websites.MaxTracked {
		many = append(many, fmt.Sprintf("m%d.example", i))
	}
	d := after(b, append(many, "b.example")...)
	if d.slotOf("b.example") != 1 || d.slotOf("m0.example") != 3 {
		t.Fatalf("slots: b %d, m0 %d", d.slotOf("b.example"), d.slotOf("m0.example"))
	}
	last := many[len(many)-1]
	if d.slotOf(last) != d.otherSlot || d.tracked(last) {
		t.Fatalf("without a free slot: %d, tracked %v", d.slotOf(last), d.tracked(last))
	}
	if !d.tracked("b.example") {
		t.Fatal("b.example has a slot and is not tracked")
	}
	for i := range d.otherSlot {
		if n := d.name(i); n == "" {
			t.Fatalf("slot %d has no name", i)
		}
	}
}

// TestSlotsFollowTheConfigThatRuns: a request that began before a reload counts for its
// website, also when the new config has it no more.
func TestSlotsFollowTheConfigThatRuns(t *testing.T) {
	running := websitesOf("alt.example")
	slots := newSlotsOfRunningWebsites(func() *modules.WebsitesOfConfig { return running }, websites.MaxTracked)
	first := slots.now()
	if first != slots.now() || !first.ownHost("alt.example") {
		t.Fatal("the slots of one config")
	}
	running = websitesOf("neu.example")
	now := slots.now()
	if now.slotOf("alt.example") != noSlot || now.slotToCount("alt.example") != 0 || now.slotToCount("neu.example") != 1 {
		t.Fatalf("alt %d counts in %d, neu in %d", now.slotOf("alt.example"), now.slotToCount("alt.example"), now.slotToCount("neu.example"))
	}
	if now.ownHost("alt.example") || !now.ownHost("neu.example") {
		t.Fatal("the hosts of the config before are own hosts still")
	}
}
