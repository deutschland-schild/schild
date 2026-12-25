package gateway_of_config

import (
	"errors"
	"testing"
)

func TestWithoutGatewayLeavesNoGateway(t *testing.T) {
	failed := errors.New("the check failed")
	err := WithoutGateway(func() error {
		if standIn == nil {
			t.Fatal("the directive has no gateway")
		}
		return failed
	})
	if err != failed || standIn != nil {
		t.Fatalf("error %v, a gateway stays bound: %v", err, standIn != nil)
	}
}
