// Command genagentspec writes contract/agentapi/openapi.json and
// contract/integration/openapi.json, the bundled API documents the gateway
// serves (D61, MVP-35). Run from contract:
//
//	go run ./cmd/genagentspec
package main

import (
	"fmt"
	"os"

	"github.com/deutschland-schild/schild/contract/apispec"
)

func main() {
	b, err := apispec.Bundle("../contracts/api", apispec.AgentDoc)
	if err == nil {
		err = os.WriteFile("agentapi/openapi.json", b, 0o644)
	}
	if err == nil {
		b, err = apispec.Bundle("../contracts/api", apispec.IntegrationDoc)
	}
	if err == nil {
		err = os.WriteFile("integration/openapi.json", b, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "genagentspec:", err)
		os.Exit(1)
	}
}
