package dashboard

import "testing"

// FEAT-02, FEAT-04: the baseline protection of a server as it holds for a website that
// sets the state of the CRS itself.
func TestBaselineOf(t *testing.T) {
	for _, c := range []struct {
		codes      []string
		withoutCRS bool
		want       string
	}{
		{nil, false, "active"},
		{[]string{"crs_detect"}, false, "degraded"},
		{[]string{"crs_off"}, false, "degraded"},
		{[]string{"crs_detect"}, true, "active"},
		{[]string{"crs_off"}, true, "active"},
		{[]string{"crs_detect", "geo_db_old"}, true, "degraded"},
		{[]string{"geo_db_old"}, true, "degraded"},
		{[]string{"crs_detect", "waf_down"}, true, "off"},
		{[]string{"waf_down"}, false, "off"},
	} {
		if got := baselineOf(c.codes, c.withoutCRS); got != c.want {
			t.Errorf("baselineOf(%v, %v) = %q, want %q", c.codes, c.withoutCRS, got, c.want)
		}
	}
}
