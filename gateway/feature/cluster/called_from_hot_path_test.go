package cluster

import "testing"

func TestGatewayAloneServes(t *testing.T) {
	if !NoCluster.InService() || NoCluster.Leaving() {
		t.Errorf("in service %v, leaving %v", NoCluster.InService(), NoCluster.Leaving())
	}
}
