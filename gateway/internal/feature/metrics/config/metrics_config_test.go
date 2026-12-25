package config

import "testing"

func TestCheck(t *testing.T) {
	for listen, ok := range map[string]bool{
		"": true, "127.0.0.1:9101": true, "[::1]:9101": true, "localhost:0": true, ":9101": true,
		"9101": false, "127.0.0.1": false, "127.0.0.1:x": false, "127.0.0.1:70000": false,
	} {
		c := MetricsConfig{Listen: listen}
		c.SetDefaults()
		if err := c.Check(); (err == nil) != ok {
			t.Errorf("%q: %v", listen, err)
		}
	}
}

func TestDefault(t *testing.T) {
	var c MetricsConfig
	c.SetDefaults()
	if c.Listen != "127.0.0.1:9101" {
		t.Errorf("%+v", c)
	}
}
